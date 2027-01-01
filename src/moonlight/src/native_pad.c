// SPDX-License-Identifier: AGPL-3.0-only
// Foreground single-player input, in the session child only. No grabs,
// device writes, hidraw, keyboard streams or system input reconfiguration.
#include "native.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define WORDS(n) (((n)+63u)/64u)
#define HAS(a,i) (((a)[(i)/64u]>>((i)%64u))&1u)
#define BIT(a,i) ((a)[(i)/64u]|=1ULL<<((i)%64u))
#define CLEAR(a,i) ((a)[(i)/64u]&=~(1ULL<<((i)%64u)))
struct device {
    int fd, number;
    bool synced, clock_ok, alternate, sony;
    uint64_t keys[WORDS(KEY_CNT)], axes[WORDS(ABS_CNT)];
    struct input_absinfo info[ABS_HAT0Y+1];
};
static struct device device[MAX_PADS];
static int owner=-1;
static bool ready, swapped, paused_slot;
static unsigned dead;
static uint64_t next_scan, total_us;
static send_gamepad emit;
static uint8_t last[12];
static struct pad_stats report;

// Linux exposes the high words first with leading zero words omitted.
static bool gamepad_bits(const uint64_t *keys) {
    return HAS(keys,BTN_SOUTH) && HAS(keys,BTN_EAST) &&
        (HAS(keys,BTN_NORTH)||HAS(keys,BTN_WEST)) &&
        !HAS(keys,KEY_A) && !HAS(keys,KEY_SPACE) && !HAS(keys,KEY_ENTER) &&
        !HAS(keys,KEY_POWER) && !HAS(keys,BTN_TOUCH) && !HAS(keys,BTN_MOUSE);
}
static bool is_pad(int number) {
    char path[96], line[480];
    snprintf(path,sizeof(path),"/sys/class/input/event%d/device/capabilities/key",number);
    FILE *f=fopen(path,"re");
    if (!f) return false;
    bool ok=fgets(line,sizeof(line),f) && strchr(line,'\n');
    fclose(f);
    if (!ok) return false;
    uint64_t keys[WORDS(KEY_CNT)]={0};
    unsigned count=0;
    char *end=NULL;
    for (char *s=strtok_r(line," \t\n",&end);s;s=strtok_r(NULL," \t\n",&end)) {
        if (count>=WORDS(KEY_CNT) || strlen(s)>16) return false;
        char *tail;
        uint64_t value=strtoull(s,&tail,16);
        if (*tail || tail==s) return false;
        memmove(keys+1,keys,count*sizeof(*keys));
        keys[0]=value;
        count++;
    }
    return gamepad_bits(keys);
}
static bool resync(struct device *d) {
    if (ioctl(d->fd,EVIOCGKEY(sizeof(d->keys)),d->keys)<0) return false;
    for (unsigned i=0;i<=ABS_HAT0Y;i++) {
        if (!HAS(d->axes,i)) continue;
        if (ioctl(d->fd,EVIOCGABS(i),&d->info[i])<0) return false;
    }
    d->synced=true;
    return true;
}
static bool attach(struct device *d,int number) {
    if (!is_pad(number)) return false;
    char path[48];
    snprintf(path,sizeof(path),"/dev/input/event%d",number);
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return false;
    struct stat st;
    struct input_id id;
    uint64_t keys[WORDS(KEY_CNT)]={0};
    struct device tmp={.fd=fd,.number=number};
    if (fstat(fd,&st) || !S_ISCHR(st.st_mode) || major(st.st_rdev)!=13 ||
        ioctl(fd,EVIOCGID,&id)<0 || (id.bustype!=BUS_USB && id.bustype!=BUS_BLUETOOTH) ||
        ioctl(fd,EVIOCGBIT(EV_KEY,sizeof(keys)),keys)<0 || !gamepad_bits(keys) ||
        ioctl(fd,EVIOCGBIT(EV_ABS,sizeof(tmp.axes)),tmp.axes)<0 ||
        !HAS(tmp.axes,ABS_X) || !HAS(tmp.axes,ABS_Y) || HAS(tmp.axes,ABS_MT_POSITION_X) ||
        !resync(&tmp)) {
        close(fd);
        return false;
    }
    // hid-sony and hid-playstation expose positional WEST/NORTH for
    // Square/Triangle. Xbox drivers use BTN_X/BTN_Y (NORTH/WEST).
    tmp.sony=id.vendor==0x054c;
    tmp.alternate=!HAS(tmp.axes,ABS_RX) && !HAS(tmp.axes,ABS_RY) &&
                  HAS(tmp.axes,ABS_Z) && HAS(tmp.axes,ABS_RZ) &&
                  (HAS(tmp.axes,ABS_GAS) || HAS(tmp.axes,ABS_BRAKE));
    int clock=CLOCK_MONOTONIC;
    tmp.clock_ok=ioctl(fd,EVIOCSCLOCKID,&clock)==0;
    *d=tmp;
    return true;
}
static int normalized(const struct device *d,unsigned axis,bool trigger) {
    if (axis>ABS_HAT0Y || !HAS(d->axes,axis)) return 0;
    const struct input_absinfo *a=&d->info[axis];
    int64_t range=(int64_t)a->maximum-a->minimum;
    if (range<1) return 0;
    int64_t v=(int64_t)a->value-a->minimum;
    if (v<0) v=0;
    if (v>range) v=range;
    if (trigger) return (int)((v*255+range/2)/range);
    int signed_val=(int)(v*65534/range)-32767;
    int x=abs(signed_val), threshold=(int)dead*32767/100;
    if (x<=threshold) return 0;
    int scaled=(x-threshold)*32767/(32767-threshold);
    return signed_val<0 ? -scaled : scaled;
}
static void pack16(uint8_t *p,int value) {
    unsigned v=(uint16_t)value;
    p[0]=(uint8_t)(v>>8); p[1]=(uint8_t)v;
}
static void encode(const struct device *d,uint8_t *p) {
    static const struct { unsigned key,flag; } map[]={
        {BTN_DPAD_UP,1},{BTN_DPAD_DOWN,2},{BTN_DPAD_LEFT,4},{BTN_DPAD_RIGHT,8},
        {BTN_START,16},{BTN_SELECT,32},{BTN_THUMBL,64},{BTN_THUMBR,128},
        {BTN_TL,256},{BTN_TR,512},{BTN_MODE,1024},
        {BTN_SOUTH,4096},{BTN_EAST,8192},{BTN_NORTH,16384},{BTN_WEST,32768}
    };
    unsigned flags=0;
    for (unsigned k=0;k<sizeof(map)/sizeof(map[0]);k++)
        if (HAS(d->keys,map[k].key)) flags|=map[k].flag;
    int x=d->info[ABS_HAT0X].value,y=d->info[ABS_HAT0Y].value;
    flags|=x<0?4:x>0?8:0; flags|=y<0?1:y>0?2:0;
    if (d->sony) flags=(flags&0x3fff)|((flags&0x4000)<<1)|((flags&0x8000)>>1);
    if (swapped) flags=(flags&0xfff)|((flags&0x5000)<<1)|((flags&0xa000)>>1);
    pack16(p,flags);
    unsigned lt=(d->alternate||!HAS(d->axes,ABS_Z))?ABS_BRAKE:ABS_Z;
    unsigned rt=(d->alternate||!HAS(d->axes,ABS_RZ))?ABS_GAS:ABS_RZ;
    p[2]=HAS(d->axes,lt)?normalized(d,lt,true):HAS(d->keys,BTN_TL2)?255:0;
    p[3]=HAS(d->axes,rt)?normalized(d,rt,true):HAS(d->keys,BTN_TR2)?255:0;
    pack16(p+4,normalized(d,ABS_X,false));
    pack16(p+6,-normalized(d,ABS_Y,false));
    pack16(p+8,normalized(d,d->alternate?ABS_Z:ABS_RX,false));
    pack16(p+10,-normalized(d,d->alternate?ABS_RZ:ABS_RY,false));
}
static void release_pad(bool retain) {
    if (owner>=0 && emit) {
        memset(last,0,sizeof(last));
        emit(0,retain?1:0,last);
    }
    owner=-1;report.active=0;
}
static void detach(unsigned i, bool unplug) {
    if (device[i].fd<0) return;
    if ((int)i==owner) release_pad(unplug && report.devices>1);
    else if (unplug && report.devices==1 && owner<0 && emit) {
        // An idle, pre-announced pad can disappear before its first input.
        static const uint8_t idle[12]={0};
        emit(0,0,idle);
    }
    close(device[i].fd);
    device[i].fd=-1;
    if (report.devices) report.devices--;
}
static void forward(int i,const struct input_event *ev) {
    if (owner>=0 && owner!=i) return;
    struct device *d=&device[i];
    uint8_t data[12];
    encode(d,data);
    if (!memcmp(last,data,sizeof(last))) return;
    if (owner<0) { owner=i;report.active=1; }
    memcpy(last,data,sizeof(last));
    emit(0,1,data);
    report.sent++;
    if (d->clock_ok) {
        uint64_t stamp=(uint64_t)ev->input_event_sec*1000000+ev->input_event_usec;
        uint64_t dt=mono_us()-stamp;
        if (dt<=5000000) {
            report.last_us=(unsigned)dt;
            if (dt>report.peak_us) report.peak_us=(unsigned)dt;
            total_us+=dt;
            report.samples++;
            report.mean_us=(unsigned)(total_us/report.samples);
        }
    }
}
void pads_start(unsigned dz,bool swap,send_gamepad fn) {
    for (int i=0;i<MAX_PADS;i++) device[i].fd=-1;
    owner=-1;memset(last,0,sizeof(last));memset(&report,0,sizeof(report));
    dead=(dz>=3 && dz<=32)?dz:13;
    swapped=swap;paused_slot=false;emit=fn;ready=fn!=NULL;next_scan=total_us=0;
}
int pads_prepare(struct pollfd fds[MAX_PADS],bool enabled) {
    if (!ready) return 0;
    if (!enabled) {
        // A toolbar, dialog or on-screen gamepad temporarily owns focus.
        // Release held input but keep the host slot for the same player.
        if (report.devices) paused_slot=true;
        release_pad(true);
        for (int i=0;i<MAX_PADS;i++) detach(i,false);
        next_scan=0;
        return 0;
    }
    uint64_t now=mono_us();
    if (now>=next_scan && owner<0) {
        next_scan=now+1200000;
        for (int j=0;j<64 && report.devices<MAX_PADS;j++) {
            int free_slot=-1;
            bool found=false;
            for (int i=0;i<MAX_PADS;i++) {
                if (device[i].fd<0) { if (free_slot<0) free_slot=i; }
                else if (device[i].number==j) found=true;
            }
            if (!found && free_slot>=0 && attach(&device[free_slot],j)) report.devices++;
        }
    }
    // We close evdev while menus own input. A disconnect during that
    // interval cannot generate POLLHUP for us. Reconcile the reserved P1
    // slot on the first foreground scan, even if no key was ever pressed.
    if (paused_slot) {
        paused_slot=false;
        if (!report.devices) {
            static const uint8_t neutral[12]={0};
            emit(0,0,neutral);
        }
    }
    for (int i=0;i<MAX_PADS;i++)
        fds[i]=(struct pollfd){.fd=device[i].fd,.events=POLLIN};
    return report.devices?MAX_PADS:0;
}
void pads_process(struct pollfd fds[MAX_PADS],int n) {
    for (int i=0;i<n;i++) {
        struct device *d=&device[i];
        if (d->fd<0 || !fds[i].revents) continue;
        if (fds[i].revents&(POLLHUP|POLLERR|POLLNVAL)) { detach(i,true);continue; }
        struct input_event ev[48];
        ssize_t size=read(d->fd,ev,sizeof(ev));
        if (size<0 && (errno==EINTR||errno==EAGAIN)) continue;
        if (size<=0 || size%sizeof(*ev)) { detach(i,true); continue; }
        for (unsigned j=0;j<size/sizeof(*ev);j++) {
            unsigned k=ev[j].code;
            if (ev[j].type==EV_SYN) {
                if (k==SYN_DROPPED) d->synced=false;
                else if (k==SYN_REPORT) {
                    if (!d->synced && !resync(d)) {detach(i,true);break;}
                    forward(i,&ev[j]);
                }
            } else if (d->synced && ev[j].type==EV_KEY && k<KEY_CNT) {
                if (ev[j].value) BIT(d->keys,k);
                else CLEAR(d->keys,k);
            } else if (d->synced && ev[j].type==EV_ABS && k<=ABS_HAT0Y)
                d->info[k].value=ev[j].value;
        }
    }
}
// Discovery alone is not sufficient: a silent evdev alias must never
// disable the working browser controller. The first live device owns P1.
bool pads_owned(void) { return ready && owner>=0; }
void pads_stop(void) {
    if (ready) for (int i=0;i<MAX_PADS;i++) detach(i,false);
    ready=false;
}
void pads_metrics(struct pad_stats *m) { *m=report; }
