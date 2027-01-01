// SPDX-License-Identifier: AGPL-3.0-only
// Non-exclusive playback through the factory Chromium WebApp anti-pop sink.
// No direct ALSA device, capture source, default route or mixer is touched.
#include "native.h"
#include <dlfcn.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>

#define PIPE_API(X) \
    X(pw_init) X(pw_thread_loop_new) X(pw_thread_loop_destroy) \
    X(pw_thread_loop_start) X(pw_thread_loop_stop) X(pw_thread_loop_get_loop) \
    X(pw_properties_new) X(pw_stream_new_simple) X(pw_stream_connect) \
    X(pw_stream_dequeue_buffer) X(pw_stream_queue_buffer) X(pw_stream_destroy)
#define DECLARE(f) static __typeof__(&f) p_##f;
PIPE_API(DECLARE)

#define RING 8192u
#define MAX_WAIT 1920u      // discard stale audio if over 40 ms behind
#define START_RESERVE 576u  // 12 ms at 48 kHz
#define MAX_RESERVE 960u    // 20 ms, even when restarting repeatedly
static struct pw_thread_loop *loop;
static struct pw_stream *stream;
static bool running;
static uint64_t started;
static atomic_uint state, volume, quantum, gaps, dropped, written, callbacks;
static atomic_uint_fast64_t audible_until, last_pull;
// The Opus callback is the only producer. PipeWire alone advances head.
// All counts are in stereo frames. No allocations, locks, IPC or logging
// on the process callback. The counters can wrap without losing position.
static int16_t samples[RING][2];
static atomic_uint head, tail, epoch;
static unsigned reader_epoch;
static bool primed;
static unsigned reserve=START_RESERVE;

void sound_set(bool audible, unsigned percent, uint64_t deadline) {
    atomic_store(&volume, percent > 100 ? 100 : percent);
    if (!audible || !percent) deadline = 0;
    if (atomic_exchange(&audible_until, deadline) && !deadline)
        atomic_fetch_add(&epoch, 1);
}

static void changed(void *data, enum pw_stream_state prev, enum pw_stream_state next, const char *error) {
    (void)data; (void)prev; (void)error;
    if (next == PW_STREAM_STATE_ERROR ||
        (next == PW_STREAM_STATE_UNCONNECTED && prev >= PW_STREAM_STATE_CONNECTING)) {
        unsigned status = atomic_load(&state);
        if (status == AUDIO_PIPEWIRE || status == AUDIO_STARTING)
            atomic_store(&state, AUDIO_NO_SINK);
    }
}

static void mix(int16_t *dst,unsigned n,uint64_t now) {
    unsigned h = atomic_load_explicit(&head, memory_order_relaxed);
    unsigned t = atomic_load_explicit(&tail, memory_order_acquire);
    unsigned count=t-h, v=atomic_load(&volume), generation=atomic_load(&epoch);
    if (now>=atomic_load(&audible_until) || generation!=reader_epoch ||
        atomic_load(&state)!=AUDIO_PIPEWIRE || !v) {
        h=t;
        primed=false;
        reader_epoch=generation;
        reserve=START_RESERVE;
    } else if (n) {
        // Start with about 2.4 Opus packets in reserve. A long server
        // quantum must not cost another entire period on every restart.
        if (count>n+MAX_WAIT) {
            unsigned discard=count-n-reserve;
            atomic_fetch_add(&dropped,discard);
            h+=discard;
            count-=discard;
        }
        unsigned take=count;
        bool resume=!primed;
        if (resume) take=count>reserve?count-reserve:0;
        if (take>n) take=n;
        if (take) {
            // The leading silence aligns a partial first block to the end
            // of this period. The next block then starts without a hole.
            unsigned start=resume?n-take:0;
            for (unsigned j=0; j<take; j++) {
                unsigned k=(h+j)&(RING-1);
                unsigned amp=resume && j<48 ? v*j/48 : v;
                dst[2*(start+j)]=(int16_t)((int)samples[k][0]*(int)amp/100);
                dst[2*(start+j)+1]=(int16_t)((int)samples[k][1]*(int)amp/100);
            }
            h+=take;
            atomic_fetch_add(&written,take);
        }
        if (primed && take<n) {
            atomic_fetch_add(&gaps,1);
            if (take && reserve<MAX_RESERVE) {
                reserve+=120;
                if (reserve>MAX_RESERVE) reserve=MAX_RESERVE;
            }
            primed=false;
        } else if (take) primed=true;
    }
    atomic_store_explicit(&head,h,memory_order_release);
}

static void play(void *unused) {
    (void)unused;
    struct pw_buffer *b = p_pw_stream_dequeue_buffer(stream);
    if (!b) return;
    struct spa_buffer *buf = b->buffer;
    if (!buf || !buf->n_datas || !buf->datas[0].data || !buf->datas[0].chunk) {
        atomic_store(&state, AUDIO_STALLED);
        p_pw_stream_queue_buffer(stream, b);
        return;
    }
    struct spa_data *d = &buf->datas[0];
    unsigned n = d->maxsize / 4;
    if (b->requested && b->requested < n) n = (unsigned)b->requested;
    if (n > 4096) n = 4096;
    int16_t *dst = d->data;
    memset(dst, 0, n*4u);
    d->chunk->offset = 0;
    d->chunk->size = n*4u;
    d->chunk->stride = 4;
    b->size = n;
    uint64_t now = mono_us();
    unsigned initial = AUDIO_STARTING;
    if (n) {
        atomic_store(&last_pull, now);
        atomic_store(&quantum, n);
        atomic_fetch_add(&callbacks, 1);
        atomic_compare_exchange_strong(&state, &initial, AUDIO_PIPEWIRE);
    }
    mix(dst,n,now);
    if (p_pw_stream_queue_buffer(stream,b)<0) atomic_store(&state, AUDIO_STALLED);
}

static const struct pw_stream_events events = {
    PW_VERSION_STREAM_EVENTS, .state_changed=changed, .process=play
};

void sound_stop(void) {
    sound_set(false,0,0);
    if (running) { p_pw_thread_loop_stop(loop); running=false; }
    if (stream) { p_pw_stream_destroy(stream); stream=NULL; }
    if (loop) { p_pw_thread_loop_destroy(loop); loop=NULL; }
}

bool sound_start(void) {
    // One streaming child per session. Set only this child's client options.
    void *module=dlopen("libpipewire-0.3.so.0",RTLD_NOW|RTLD_LOCAL);
    atomic_store(&state,AUDIO_NO_LIB);
#define LOAD(f) if (!module || !(p_##f=(__typeof__(&f))dlsym(module,#f))) return false;
    PIPE_API(LOAD)
    atomic_store(&state,AUDIO_NO_SINK);
    p_pw_init(NULL,NULL);
    loop=p_pw_thread_loop_new("moonlight-out",NULL);
    if (!loop) return false;
    struct pw_properties *props=p_pw_properties_new(
        PW_KEY_APP_NAME, "Moonlight",
        PW_KEY_MEDIA_TYPE, "Audio",
        PW_KEY_MEDIA_CATEGORY, "Playback",
        PW_KEY_MEDIA_ROLE, "Game",
        PW_KEY_NODE_NAME, "moonlight.stream.playback",
        PW_KEY_NODE_LATENCY, "240/48000",
        PW_KEY_TARGET_OBJECT, "chromium-app-fc-in",
        "node.dont-fallback","true", "node.dont-reconnect","true",
        "stream.dont-remix","true", NULL);
    if (!props) goto failed;
    stream=p_pw_stream_new_simple(p_pw_thread_loop_get_loop(loop),"Moonlight",props,&events,NULL);
    if (!stream) goto failed;
    uint8_t pod[1024];
    struct spa_pod_builder builder=SPA_POD_BUILDER_INIT(pod,sizeof(pod));
    const struct spa_pod *param=spa_format_audio_raw_build(&builder,SPA_PARAM_EnumFormat,
        &SPA_AUDIO_INFO_RAW_INIT(.format=SPA_AUDIO_FORMAT_S16_LE,.channels=2,.rate=48000,
                                 .position={SPA_AUDIO_CHANNEL_FL,SPA_AUDIO_CHANNEL_FR}));
    started=mono_us();
    atomic_store(&state,AUDIO_STARTING);
    if (!param || p_pw_stream_connect(stream,PW_DIRECTION_OUTPUT,PW_ID_ANY,
        PW_STREAM_FLAG_AUTOCONNECT|PW_STREAM_FLAG_MAP_BUFFERS|PW_STREAM_FLAG_DONT_RECONNECT|
        PW_STREAM_FLAG_RT_PROCESS,
        &param,1)<0 || p_pw_thread_loop_start(loop)<0) goto failed;
    running=true;
    return true;
failed:
    sound_stop();
    atomic_store(&state,AUDIO_NO_SINK);
    return false;
}

void sound_tick(void) {
    unsigned s=atomic_load(&state);
    if (!running) return;
    uint64_t last=atomic_load(&last_pull), now=mono_us();
    if (s==AUDIO_STARTING && now>started+1600000)
        atomic_compare_exchange_strong(&state,&s,AUDIO_NO_SINK);
    else if (s==AUDIO_PIPEWIRE && last && now>last+420000)
        atomic_compare_exchange_strong(&state,&s,AUDIO_STALLED);
    if (atomic_load(&state)>=AUDIO_NO_SINK) sound_stop();
}

bool sound_submit(const int16_t *pcm, unsigned count) {
    // Do not play the same onset on both the fallback and the native
    // output. After a failed request, hand subsequent PCM to the UI.
    unsigned path=atomic_load(&state);
    if (path==AUDIO_BROWSER || path==AUDIO_STARTING) return true;
    if (path!=AUDIO_PIPEWIRE) return false;
    if (mono_us()>=atomic_load(&audible_until)) return true;
    unsigned t=atomic_load_explicit(&tail,memory_order_relaxed);
    unsigned h=atomic_load_explicit(&head,memory_order_acquire);
    if (count>RING || (t-h)>RING-count) {
        atomic_fetch_add(&dropped,count);
        return true;
    }
    unsigned first=RING-(t&(RING-1));
    if (first>count) first=count;
    memcpy(samples[t&(RING-1)],pcm,first*4u);
    if (count>first) memcpy(samples,pcm+2*first,(count-first)*4u);
    atomic_store_explicit(&tail,t+count,memory_order_release);
    return true;
}
void sound_metrics(struct sound_stats *m) {
    unsigned h=atomic_load(&head), t=atomic_load(&tail);
    *m=(struct sound_stats){
        .path=atomic_load(&state),.frames=atomic_load(&written),
        .queued=t-h<=RING ? t-h : 0,.gaps=atomic_load(&gaps),.dropped=atomic_load(&dropped),
        .quantum=atomic_load(&quantum),.callbacks=atomic_load(&callbacks)
    };
}
