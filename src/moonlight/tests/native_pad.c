// SPDX-License-Identifier: AGPL-3.0-only
// Pure unit tests: synthetic events and anonymous pipes, no input devices.
#undef NDEBUG
#include "../src/native_pad.c"
#include <assert.h>
static unsigned deliveries, latest_mask;
static uint8_t latest[12];
static uint16_t word16(unsigned n){return (uint16_t)((latest[n]<<8)|latest[n+1]);}
static void sink(unsigned player,unsigned mask,const uint8_t *state) {
    assert(player==0 && mask<=1); deliveries++; latest_mask=mask;
    memcpy(latest,state,sizeof(latest));
}
static void axis(struct device *d,unsigned a,int lo,int hi,int current) {
    BIT(d->axes,a);
    d->info[a]=(struct input_absinfo){.minimum=lo,.maximum=hi,.value=current};
}
int main(void) {
    uint64_t keys[WORDS(KEY_CNT)]={0};
    BIT(keys,BTN_SOUTH); BIT(keys,BTN_EAST); BIT(keys,BTN_NORTH);
    assert(gamepad_bits(keys)); BIT(keys,KEY_A); assert(!gamepad_bits(keys));
    CLEAR(keys,KEY_A); BIT(keys,BTN_TOUCH); assert(!gamepad_bits(keys));
    pads_start(13,false,sink);
    struct device *d=&device[0];
    int both[2][2];
    for(unsigned i=0;i<2;i++){
        assert(pipe(both[i])==0);
        device[i].fd=both[i][0];device[i].synced=true;report.devices++;
    }
    struct input_event sync={.type=EV_SYN,.code=SYN_REPORT};
    axis(d,ABS_X,-32768,32767,3);axis(d,ABS_Y,-32768,32767,916);
    axis(d,ABS_Z,0,255,0);axis(d,ABS_RZ,0,255,0);
    forward(0,&sync);assert(!pads_owned() && deliveries==0);
    BIT(d->keys,BTN_NORTH);
    forward(0,&sync);assert(pads_owned() && word16(0)==0x4000);
    d->sony=true; forward(0,&sync);assert(word16(0)==0x8000);
    swapped=true; forward(0,&sync);assert(word16(0)==0x4000);
    BIT(device[1].keys,BTN_EAST);
    forward(1,&sync);assert(deliveries==3 && word16(0)==0x4000);
    CLEAR(d->keys,BTN_NORTH);
    d->info[ABS_X].value=-32768; d->info[ABS_Y].value=-32768;
    d->info[ABS_Z].value=123; d->info[ABS_RZ].value=255;
    d->info[ABS_HAT0X].value=1; d->info[ABS_HAT0Y].value=-1;
    forward(0,&sync);
    assert(word16(0)==9 && latest[2]==123 && latest[3]==255);
    assert((int16_t)word16(4)==-32767 && word16(6)==32767);
    d->alternate=true;axis(d,ABS_GAS,0,1023,1023);axis(d,ABS_BRAKE,0,1023,512);
    forward(0,&sync);assert(latest[2]==128 && latest[3]==255);
    detach(0,true);assert(!pads_owned() && latest_mask==1 && !word16(0));
    forward(1,&sync);assert(pads_owned() && word16(0)==0x1000);
    release_pad(true);assert(!pads_owned() && !word16(0) && latest_mask==1);
    detach(1,true);assert(latest_mask==0 && report.devices==0);
    close(both[0][1]);close(both[1][1]);
    // The controller is unplugged during a dialog while all evdev fds
    // are closed. Never access real devices in this unit test.
    struct pollfd fds[MAX_PADS];
    assert(pipe(both[0])==0);device[0].fd=both[0][0];report.devices++;
    BIT(device[0].keys,BTN_SOUTH);forward(0,&sync);
    assert(!pads_prepare(fds,false));assert(paused_slot && latest_mask==1);
    assert(!pads_prepare(fds,false));assert(paused_slot && latest_mask==1);
    close(both[0][1]);
    unsigned before=deliveries;
    next_scan=UINT64_MAX;
    assert(!pads_prepare(fds,true));assert(!paused_slot && latest_mask==0);
    assert(!pads_prepare(fds,true));assert(deliveries==before+1);
    pads_stop();assert(!ready);
    puts("ok: classification, axes, triggers, button layout, ownership, pause, hot unplug and unplug during a modal");
    return 0;
}
