// SPDX-License-Identifier: AGPL-3.0-only
// Optional, entirely local display path. Feed H.264 or HEVC access units to the firmware
// decoder. Deliver only local, validated frames. No format probing or input URLs.
#include "compat.h"
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <libavcodec/avcodec.h>
#include <libavutil/frame.h>
#include <turbojpeg.h>

#if LIBAVCODEC_VERSION_MAJOR != 60 || LIBAVUTIL_VERSION_MAJOR != 58
#error Use the pinned FFmpeg 6 headers in scripts/fetch_sysroot.py
#endif

#define CODEC_API(X) \
  X(avcodec_version) X(avcodec_find_decoder) X(avcodec_alloc_context3) \
  X(avcodec_open2) X(avcodec_free_context) X(avcodec_send_packet) \
  X(avcodec_receive_frame) X(avcodec_flush_buffers) X(av_packet_alloc) \
  X(av_new_packet) X(av_packet_unref) X(av_packet_free)
#define FRAME_API(X) \
  X(avutil_version) X(av_frame_alloc) X(av_frame_unref) X(av_frame_free) X(av_frame_clone)
#define JPEG_API(X) \
  X(tjInitCompress) X(tjCompressFromYUVPlanes) X(tjFree) X(tjDestroy)
#define DECLARE(fn) static __typeof__(&fn) p_##fn;
CODEC_API(DECLARE)
FRAME_API(DECLARE)
JPEG_API(DECLARE)

static AVCodecContext *context;
static AVFrame *frame;
static AVPacket *pkt;
static tjhandle encoder;
static compat_output output;
static uint8_t *planes_buffer;
static size_t planes_capacity;
static bool direct_yuv;
static int (*pack_i420)(const char *, char *, int, int, int);
static uint8_t *lossless;
static size_t lossless_capacity;
static unsigned retry_lz4;


// FFmpeg must receive every reference frame in order. Only the decoded,
// independent display pictures may be superseded by a newer one. The
// sender holds one refcounted picture, with room for one waiting frame.
static pthread_t output_thread;
static pthread_mutex_t display_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static AVFrame *waiting;
static size_t unit_length;
static bool running, stop_sender;
static atomic_uint not_presented;
unsigned compat_skipped(void) { return atomic_load(&not_presented); }
static bool local_image(const AVFrame *frame, size_t input_size);
static void *send_latest(void *unused) {
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&display_lock);
        while (!waiting && !stop_sender) pthread_cond_wait(&ready, &display_lock);
        AVFrame *image = waiting;
        waiting = NULL;
        size_t length = unit_length;
        bool stop = stop_sender;
        pthread_mutex_unlock(&display_lock);
        bool ok = stop || local_image(image, length);
        p_av_frame_free(&image);
        if (stop) return NULL;
        if (!ok) {
            pthread_mutex_lock(&display_lock);
            stop_sender = true;
            pthread_mutex_unlock(&display_lock);
            output('Z', "", 0);
            return NULL;
        }
    }
}

static bool present(AVFrame *decoded, size_t length) {
    if (!running) return local_image(decoded, length);
    AVFrame *copy = p_av_frame_clone(decoded);
    if (!copy) return false;
    pthread_mutex_lock(&display_lock);
    if (stop_sender) {
        pthread_mutex_unlock(&display_lock);
        p_av_frame_free(&copy);
        return false;
    }
    AVFrame *old = waiting;
    waiting = copy;
    unit_length = length;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&display_lock);
    if (old) {
        atomic_fetch_add(&not_presented, 1);
        p_av_frame_free(&old);
    }
    return true;
}

void compat_destroy(void) {
    if (running) {
        pthread_mutex_lock(&display_lock);
        stop_sender = true;
        pthread_cond_signal(&ready);
        pthread_mutex_unlock(&display_lock);
        pthread_join(output_thread,NULL);
        running = false;
    }
    if (waiting) p_av_frame_free(&waiting);
    if (pkt) p_av_packet_free(&pkt);
    if (frame) p_av_frame_free(&frame);
    if (context) p_avcodec_free_context(&context);
    if (encoder) p_tjDestroy(encoder);
    free(lossless);
    lossless = NULL;
    lossless_capacity = 0;
    retry_lz4 = 0;
    pack_i420 = NULL;
    free(planes_buffer);
    planes_buffer = NULL;
    planes_capacity = 0;
    encoder = NULL;
    output = NULL;
}

bool compat_init(compat_output emit, bool hevc, bool planar) {
    // One worker = one session. All DSOs stay mapped until process exit.
    void *dll = dlopen("libavutil.so.58", RTLD_NOW | RTLD_LOCAL);
#define RESOLVE(fn) if (!dll || !(p_##fn = (__typeof__(&fn))dlsym(dll, #fn))) return false;
    FRAME_API(RESOLVE)
    dll = dlopen("libavcodec.so.60", RTLD_NOW | RTLD_LOCAL);
    CODEC_API(RESOLVE)
    direct_yuv = planar;
    if (direct_yuv) {
        // Optional acceleration of local transport. No changes on the network link.
        dll = dlopen("liblz4.so.1", RTLD_NOW | RTLD_LOCAL);
        if (dll) pack_i420 = (__typeof__(pack_i420))dlsym(dll,"LZ4_compress_fast");
    } else {
        dll = dlopen("libturbojpeg.so.0", RTLD_NOW | RTLD_LOCAL);
        JPEG_API(RESOLVE)
    }
    if ((p_avcodec_version() >> 16) != 60 || (p_avutil_version() >> 16) != 58) return false;
    const AVCodec *codec = p_avcodec_find_decoder(hevc ? AV_CODEC_ID_HEVC : AV_CODEC_ID_H264);
    if (!codec || !(context = p_avcodec_alloc_context3(codec))) return false;
    context->thread_count = 2;
    context->thread_type = FF_THREAD_SLICE;
    context->flags |= AV_CODEC_FLAG_LOW_DELAY;
    context->max_pixels = 1920 * (planar ? 1216 : 1088); // includes macroblock padding
    if (p_avcodec_open2(context, codec, NULL) < 0 ||
        !(frame = p_av_frame_alloc()) || !(pkt = p_av_packet_alloc()) ||
        (!direct_yuv && !(encoder = p_tjInitCompress()))) {
        compat_destroy();
        return false;
    }
    output = emit;
    atomic_store(&not_presented,0);
    stop_sender = false;
    if (emit && direct_yuv)
        running = pthread_create(&output_thread,NULL,send_latest,NULL)==0;
    return true;
}

static void send_planes(uint8_t *msg, size_t total) {
    // Each frame is independent. Only send blocks that save at least 1/8.
    // Lack of the library, a tight memory budget or noisy video falls back
    // to raw I420 with the exact same layout and timing.
    if (retry_lz4 > 0) retry_lz4--;
    else if (pack_i420 && total > 15) {
        int raw = (int)(total - 15);
        int limit = raw * 7 / 8;
        if (lossless_capacity < total) {
            uint8_t *fresh = realloc(lossless, total);
            if (fresh) {
                lossless = fresh;
                lossless_capacity = total;
            }
        }
        if (lossless_capacity >= total) {
            int n = pack_i420((const char *)msg+15,(char *)lossless+15,raw,limit,3);
            if (n > 0 && n <= limit) {
                memcpy(lossless,msg,15);
                lossless[10] = 1;
                output('Y',lossless,(size_t)n + 15);
                return;
            }
        }
        retry_lz4 = 10;
    }
    output('Y',msg,total);
}

static bool local_image(const AVFrame *frame, size_t input_size) {
    if (frame->width < 1 || frame->width > 1920 ||
        frame->height < 1 || frame->height > (direct_yuv ? 1200 : 1080) ||
        (frame->format != AV_PIX_FMT_YUV420P && frame->format != AV_PIX_FMT_YUVJ420P))
        return false;
    const unsigned char *planes[] = {frame->data[0], frame->data[1], frame->data[2]};
    for (unsigned i = 0; i < 3; i++) {
        if (!planes[i] || frame->linesize[i] < (i ? (frame->width + 1) / 2 : frame->width)) return false;
    }
    if (direct_yuv) {
        // Only copy active samples. Stride padding is never transported.
        // 15 bytes after the type tag align the Y plane to a 16-byte offset.
        unsigned w = (unsigned)frame->width, h = (unsigned)frame->height;
        if ((w | h) & 1) return false;
        size_t total = 15 + (size_t)w * h * 3 / 2;
        if (total > planes_capacity) {
            uint8_t *fresh = realloc(planes_buffer, total);
            if (!fresh) return false;
            planes_buffer = fresh;
            planes_capacity = total;
        }
        uint8_t *msg = planes_buffer;
        uint32_t count = htonl((uint32_t)input_size);
        uint16_t width = htons(w),height = htons(h);
        memcpy(msg,&count,4);
        memcpy(msg+4,&width,2);
        memcpy(msg+6,&height,2);
        msg[8] = frame->color_range==AVCOL_RANGE_JPEG || frame->format==AV_PIX_FMT_YUVJ420P;
        msg[9] = frame->colorspace!=AVCOL_SPC_SMPTE170M && frame->colorspace!=AVCOL_SPC_BT470BG;
        memset(msg+10,0,5);
        size_t off = 15;
        for (unsigned i = 0; i < 3; i++) {
            const unsigned cols = i ? w/2 : w, rows = i ? h/2 : h;
            const size_t stride = (size_t)frame->linesize[i];
            for (unsigned y = 0; y < rows; y++) {
                memcpy(msg+off,planes[i]+stride*y,cols);
                off+=cols;
            }
        }
        send_planes(msg,total);
        return true;
    }
    unsigned char *jpg = NULL;
    unsigned long length = 0;
    int err = p_tjCompressFromYUVPlanes(encoder, planes, frame->width, frame->linesize,
              frame->height, TJSAMP_420, &jpg, &length, 86, TJFLAG_FASTDCT);
    if (err < 0 || !jpg || length == 0 || length > 4u * 1024u * 1024u) {
        if (jpg) p_tjFree(jpg);
        return false;
    }
    // Report the original access unit size in the network bitrate, not local IPC size.
    uint8_t *message = malloc(length + 4);
    if (message) {
        uint32_t bytes = htonl((uint32_t)input_size);
        memcpy(message, &bytes, 4);
        memcpy(message + 4, jpg, length);
        output('J', message, length + 4);
    }
    p_tjFree(jpg);
    bool ok = message != NULL;
    free(message);
    return ok;
}

bool compat_decode(const uint8_t *bytes, size_t n) {
    if (!context || !output || !bytes || n == 0 || n > INT_MAX || p_av_new_packet(pkt, (int)n) < 0)
        return false;
    memcpy(pkt->data, bytes, n);
    int ret = p_avcodec_send_packet(context, pkt);
    p_av_packet_unref(pkt);
    while (ret >= 0) {
        ret = p_avcodec_receive_frame(context, frame);
        if (ret == AVERROR(EAGAIN)) return true;
        if (ret < 0) break;
        bool ok = present(frame,n);
        p_av_frame_unref(frame);
        if (!ok) break;
    }
    p_avcodec_flush_buffers(context);
    return false;
}
