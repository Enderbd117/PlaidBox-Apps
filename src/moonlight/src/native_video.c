// SPDX-License-Identifier: AGPL-3.0-only
// Decode the original access units here, not a copy received from the UI.
// One decoding thread, one render thread, at most one pending AVFrame.
// Discard superseded pictures, never a compressed reference frame.
#include "native_surface.h"
#include <libavcodec/avcodec.h>
#include <libavutil/hwcontext.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if LIBAVCODEC_VERSION_MAJOR != 60 || LIBAVUTIL_VERSION_MAJOR != 58
#error Use the FFmpeg 6 headers pinned in scripts/build-packages.json
#endif
#define CODEC(X) X(avcodec_version) X(avcodec_find_decoder) X(avcodec_alloc_context3) \
    X(avcodec_open2) X(avcodec_free_context) X(avcodec_send_packet) X(avcodec_receive_frame) \
    X(avcodec_flush_buffers) X(av_packet_alloc) X(av_new_packet) X(av_packet_unref) X(av_packet_free)
#define FRAME(X) X(avutil_version) X(av_frame_alloc) X(av_frame_unref) X(av_frame_free) X(av_frame_clone)
#define OPTIONAL(X) X(avcodec_get_hw_config) X(av_hwdevice_ctx_create) X(av_hwframe_transfer_data) \
    X(av_hwframe_map) X(av_buffer_unref)
#define DECL(f) static __typeof__(&f) p_##f;
CODEC(DECL)
FRAME(DECL)
OPTIONAL(DECL)
#define LOAD(f) if (!lib || !(p_##f=(__typeof__(&f))dlsym(lib,#f))) return false;
#define OPT(f) p_##f=(__typeof__(&f))dlsym(lib,#f)
static const AVCodec *codec;
static AVCodecContext *dec;
static AVPacket *packet;
static AVFrame *decoded;
static bool can_software, tried_hw;
static unsigned requested_w,requested_h, bad_frames;
static atomic_bool active, finishing;
static atomic_uint path, reason, hw_frames, slow_gl, received, skipped, bytes;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pending=PTHREAD_COND_INITIALIZER;
static pthread_t thread;
static bool joined, started, initialized;
static struct layout layout;
static struct picture { AVFrame *ref; uint64_t arrival, decoded; } next;
static unsigned window[120], shown, decode_us, last_us;
static uint64_t total;
static bool resolve(void) {
    void *lib=dlopen("libavutil.so.58",RTLD_NOW|RTLD_LOCAL);
    FRAME(LOAD)
    OPT(av_hwdevice_ctx_create);OPT(av_hwframe_transfer_data);OPT(av_hwframe_map);OPT(av_buffer_unref);
    lib=dlopen("libavcodec.so.60",RTLD_NOW|RTLD_LOCAL);
    CODEC(LOAD)
    OPT(avcodec_get_hw_config);
    return (p_avcodec_version()>>16)==60 && (p_avutil_version()>>16)==58;
}
static enum AVPixelFormat choose(AVCodecContext *c,const enum AVPixelFormat *formats) {
    if (c->hw_device_ctx) {
        for (const enum AVPixelFormat *f=formats;*f!=AV_PIX_FMT_NONE;f++)
            if (*f==AV_PIX_FMT_VAAPI) return *f;
    }
    if (can_software) {
        for (const enum AVPixelFormat *f=formats;*f!=AV_PIX_FMT_NONE;f++)
            if (*f==AV_PIX_FMT_YUV420P || *f==AV_PIX_FMT_YUVJ420P || *f==AV_PIX_FMT_NV12) return *f;
    }
    return AV_PIX_FMT_NONE;
}
static unsigned setup_va(AVCodecContext *c) {
    if (!p_av_hwdevice_ctx_create || !p_av_hwframe_transfer_data || !p_avcodec_get_hw_config ||
        !p_av_buffer_unref) return V_NO_VA;
    bool supported=false;
    for (int i=0;i<32;i++) {
        const AVCodecHWConfig *cfg=p_avcodec_get_hw_config(codec,i);
        if (!cfg) break;
        if (cfg->pix_fmt==AV_PIX_FMT_VAAPI && cfg->device_type==AV_HWDEVICE_TYPE_VAAPI &&
            (cfg->methods&AV_CODEC_HW_CONFIG_METHOD_HW_DEVICE_CTX)) { supported=true;break; }
    }
    if (!supported) return V_NO_FORMAT;
    bool exists=false;
    for (int i=128;i<=135;i++) {
        char path[48];
        snprintf(path,sizeof(path),"/dev/dri/renderD%d",i);
        if (access(path,F_OK)!=0) continue;
        exists=true;
        if (access(path,R_OK|W_OK)!=0) continue;
        AVBufferRef *device=NULL;
        if (p_av_hwdevice_ctx_create(&device,AV_HWDEVICE_TYPE_VAAPI,path,NULL,0)==0 && device) {
            c->hw_device_ctx=device;
            return V_NONE;
        }
        if (device) p_av_buffer_unref(&device);
    }
    return exists ? V_NO_VA : V_NO_NODE;
}
static bool open_decoder(bool try_hw) {
    if (dec) p_avcodec_free_context(&dec);
    dec=p_avcodec_alloc_context3(codec);
    if (!dec) return false;
    unsigned why=try_hw?setup_va(dec):V_NO_VA;
    tried_hw=why==V_NONE;
    atomic_store(&reason,why);
    if (!tried_hw && !can_software) return false;
    dec->thread_count=tried_hw?1:2;
    dec->thread_type=FF_THREAD_SLICE;
    dec->flags|=AV_CODEC_FLAG_LOW_DELAY;
    dec->max_pixels=1920*1216;
    dec->get_format=choose;
    if (tried_hw) dec->extra_hw_frames=4;
    if (p_avcodec_open2(dec,codec,NULL)>=0) return true;
    if (tried_hw && can_software) return open_decoder(false);
    atomic_store(&reason,V_NO_CODEC);return false;
}
static void drop_route(unsigned why) {
    atomic_store(&reason,why);
    atomic_store(&active,false);
    pthread_mutex_lock(&lock);
    pthread_cond_signal(&pending);
    pthread_mutex_unlock(&lock);
}
static bool pixels_ok(const AVFrame *f) {
    if (!f || f->width<2 || f->height<2 || f->width>1920 || f->height>1200 ||
        ((f->width|f->height)&1)) return false;
    bool nv=f->format==AV_PIX_FMT_NV12;
    if (!nv && f->format!=AV_PIX_FMT_YUV420P && f->format!=AV_PIX_FMT_YUVJ420P) return false;
    for (int i=0;i<(nv?2:3);i++)
        if (!f->data[i] || f->linesize[i]<(i&&!nv?f->width/2:f->width) || f->linesize[i]>16384)
            return false;
    return true;
}

static unsigned display(struct view *v,const AVFrame *frame,AVFrame *temp,bool *allow_map) {
    if (frame->format!=AV_PIX_FMT_VAAPI)
        return pixels_ok(frame)?view_draw(v,frame,NULL,false):0;
    unsigned result=0;
    if (*allow_map && v->gl && !v->slow_gl && p_av_hwframe_map) {
        temp->format=AV_PIX_FMT_DRM_PRIME;
        if (!p_av_hwframe_map(temp,frame,AV_HWFRAME_MAP_READ|AV_HWFRAME_MAP_DIRECT) &&
            temp->format==AV_PIX_FMT_DRM_PRIME && temp->data[0])
            result=view_draw(v,frame,(const AVDRMFrameDescriptor*)temp->data[0],true);
        p_av_frame_unref(temp);
        if (result) return result;
        // Unsupported modifiers must not trigger a costly retry every frame.
        *allow_map=false;
    }
    if (p_av_hwframe_transfer_data(temp,frame,0)==0 && pixels_ok(temp)) {
        temp->color_range=frame->color_range;
        temp->colorspace=frame->colorspace;
        result=view_draw(v,temp,NULL,true);
    }
    p_av_frame_unref(temp);
    return result;
}
static struct timespec limit(unsigned ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME,&ts);
    ts.tv_nsec+=ms*1000000L;
    ts.tv_sec+=ts.tv_nsec/1000000000L;
    ts.tv_nsec%=1000000000L;
    return ts;
}

static void *draw_latest(void *unused) {
    (void)unused;
    struct view view;
    bool ready=view_start(&view,can_software);
    AVFrame *temp=p_av_frame_alloc();
    if (!temp || (!can_software && view.slow_gl)) ready=false;
    if (!ready) atomic_store(&reason,!view.parent?V_NO_WINDOW:V_NO_DISPLAY);
    atomic_store(&slow_gl,view.gl && view.slow_gl);
    pthread_mutex_lock(&lock);
    atomic_store(&active,ready && !atomic_load(&finishing));
    initialized=true;
    pthread_cond_signal(&pending);
    pthread_mutex_unlock(&lock);
    // Hold a reference to the last displayed surface only while visible.
    // No second decode or copy. Static host desktops may send no new video
    // at all while QtCar resizes the app or uncovers part of the image.
    AVFrame *presented=NULL;
    bool allow_map=true;
    unsigned failures=0;
    uint64_t last_config=0;
    while (atomic_load(&active) && !atomic_load(&finishing)) {
        pthread_mutex_lock(&lock);
        if (!next.ref && last_config==layout.at && atomic_load(&active)) {
            struct timespec ts=limit(110);
            pthread_cond_timedwait(&pending,&lock,&ts);
        }
        struct layout ui=layout;
        last_config=ui.at;
        struct picture item=next;
        next.ref=NULL;
        pthread_mutex_unlock(&lock);
        bool valid=ui.at && (ui.flags&UI_VISIBLE) && !(ui.flags&UI_HIDE) &&
                   mono_us()<ui.at+1000*LEASE_MS && atomic_load(&active) && !atomic_load(&finishing);
        if (!valid && presented) p_av_frame_free(&presented);
        // Keep the cancel button accessible until a real frame is ready.
        if (!view_set(&view,valid && (presented || item.ref)?&ui:NULL)) {
            if (item.ref) p_av_frame_free(&item.ref);
            drop_route(V_NO_WINDOW);break;
        }
        bool repeat=!item.ref;
        if (repeat && (!valid || !presented || !view.repaint)) continue;
        if (!valid) {
            p_av_frame_free(&item.ref);
            atomic_fetch_add(&skipped,1);continue;
        }
        unsigned mode=display(&view,repeat?presented:item.ref,temp,&allow_map);
        uint64_t end=mono_us();
        if (!mode) {
            if (item.ref) {
                p_av_frame_free(&item.ref);
                atomic_fetch_add(&skipped,1);
            }
            if (++failures>=3) { drop_route(V_RENDER_ERROR);break; }
            continue;
        }
        failures=0;view.repaint=false;
        atomic_store(&path,mode);
        // A repaint is not a new video frame or a network timing sample.
        if (repeat) continue;
        if (presented) p_av_frame_free(&presented);
        presented=item.ref;
        pthread_mutex_lock(&lock);
        last_us=(unsigned)(end-item.arrival);
        decode_us=(unsigned)(item.decoded-item.arrival);
        window[shown%120]=last_us;
        total+=last_us;shown++;
        pthread_mutex_unlock(&lock);
    }
    if (presented) p_av_frame_free(&presented);
    if (temp) p_av_frame_free(&temp);
    view_end(&view);
    return NULL;
}
void video_layout(const struct layout *ui) {
    if (!atomic_load(&active)) return;
    pthread_mutex_lock(&lock);
    layout=*ui;
    pthread_cond_signal(&pending);
    pthread_mutex_unlock(&lock);
}
bool video_active(void){return atomic_load(&active);}

void video_stop(void) {
    atomic_store(&finishing,true);atomic_store(&active,false);
    if (started && !joined) {
        pthread_mutex_lock(&lock);
        pthread_cond_signal(&pending);
        pthread_mutex_unlock(&lock);
        pthread_join(thread,NULL);joined=true;
    }
    if (next.ref) p_av_frame_free(&next.ref);
    if (packet) p_av_packet_free(&packet);
    if (decoded) p_av_frame_free(&decoded);
    if (dec) p_avcodec_free_context(&dec);
}
bool video_start(bool hevc,bool software_ok,unsigned w,unsigned h) {
    can_software=software_ok;
    requested_w=w;requested_h=h;
    atomic_store(&reason,V_NO_CODEC);
    if (!resolve() || !(codec=p_avcodec_find_decoder(hevc?AV_CODEC_ID_HEVC:AV_CODEC_ID_H264)) ||
        !(packet=p_av_packet_alloc()) || !(decoded=p_av_frame_alloc()) || !open_decoder(true)) {
        video_stop();return false;
    }
    started=!pthread_create(&thread,NULL,draw_latest,NULL);
    if (!started) {atomic_store(&reason,V_NO_DISPLAY);video_stop();return false;}
    pthread_mutex_lock(&lock);
    struct timespec ts=limit(1800);
    while (!initialized && !pthread_cond_timedwait(&pending,&lock,&ts)) {}
    if (!initialized) {
        atomic_store(&finishing,true);atomic_store(&reason,V_TIMEOUT);
    }
    bool ok=initialized && atomic_load(&active);
    pthread_mutex_unlock(&lock);
    // Don't wait for a slow graphics driver on the connection thread.
    return ok;
}

bool video_packet(const uint8_t *p,size_t len,bool idr,uint64_t arrival) {
    if (!video_active() || !p || !len || len>8*1024*1024 ||
        p_av_new_packet(packet,(int)len)<0) return false;
    memcpy(packet->data,p,len);
    if (idr) packet->flags|=AV_PKT_FLAG_KEY;
    atomic_fetch_add(&received,1);
    atomic_fetch_add(&bytes,(unsigned)len);
    int r=p_avcodec_send_packet(dec,packet);
    p_av_packet_unref(packet);
    while (r>=0) {
        r=p_avcodec_receive_frame(dec,decoded);
        if (r==AVERROR(EAGAIN)) return true;
        if (r<0) break;
        if (decoded->width!=(int)requested_w || decoded->height!=(int)requested_h ||
            (decoded->format!=AV_PIX_FMT_VAAPI && !pixels_ok(decoded))) {
            p_av_frame_unref(decoded);
            drop_route(V_NO_FORMAT);return false;
        }
        if (decoded->format==AV_PIX_FMT_VAAPI) atomic_fetch_add(&hw_frames,1);
        else if (tried_hw) atomic_store(&reason,V_NO_FORMAT);
        AVFrame *picture=p_av_frame_clone(decoded);
        p_av_frame_unref(decoded);
        if (!picture) break;
        bad_frames=0;
        pthread_mutex_lock(&lock);
        AVFrame *old=next.ref;
        next=(struct picture){picture,arrival,mono_us()};
        pthread_cond_signal(&pending);
        pthread_mutex_unlock(&lock);
        if (old) {atomic_fetch_add(&skipped,1);p_av_frame_free(&old);}
    }
    if (tried_hw && can_software) {
        if (!open_decoder(false)) drop_route(V_DECODE_ERROR);
    } else if (++bad_frames>=2) drop_route(V_DECODE_ERROR);
    else p_avcodec_flush_buffers(dec);
    return false;
}
static int compare(const void *a,const void *b) {
    unsigned x=*(const unsigned*)a,y=*(const unsigned*)b;
    return (x>y)-(x<y);
}
void video_metrics(struct video_stats *m) {
    unsigned history[120];
    pthread_mutex_lock(&lock);
    unsigned n=shown<120?shown:120;
    memcpy(history,window,n*sizeof(*history));
    *m=(struct video_stats){
        .path=video_active()?atomic_load(&path):PATH_BROWSER,.reason=atomic_load(&reason),
        .hardware=atomic_load(&hw_frames),.software_gl=atomic_load(&slow_gl),
        .received=atomic_load(&received),.shown=shown,.skipped=atomic_load(&skipped),
        .bytes=atomic_load(&bytes),.last_us=last_us,.decode_us=decode_us,
        .mean_us=shown?(unsigned)(total/shown):0
    };
    pthread_mutex_unlock(&lock);
    if (n) {
        qsort(history,n,sizeof(*history),compare);
        m->p95_us=history[(n*95+99)/100-1];
    }
}
