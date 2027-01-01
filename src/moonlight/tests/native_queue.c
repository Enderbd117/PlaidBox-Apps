// SPDX-License-Identifier: AGPL-3.0-only
#undef NDEBUG
#include "../src/native_audio.c"
#include <stdio.h>
#include <assert.h>
// Finite synthetic 48 kHz source, 5 ms packets, checked at different
// phases relative to the independently running audio graph.
int main(void){
    atomic_store(&state,AUDIO_PIPEWIRE);
    int16_t block[8192],out[8192];
    for(int i=0;i<4096;i++){block[i*2]=10000;block[i*2+1]=-5000;}
    unsigned quanta[]={128,240,512,1024,2048};
    for(unsigned run=0;run<5;run++){
      unsigned n=quanta[run],missing=0,under=0,tailMax=0;
      uint64_t lag=0,ticks=0;
      for(unsigned p=0;p<12;p++){
        atomic_store(&head,0);atomic_store(&tail,0);atomic_store(&gaps,0);atomic_store(&dropped,0);
        primed=false;reserve=START_RESERVE;reader_epoch=atomic_load(&epoch);
        sound_set(true,70,UINT64_MAX);
        unsigned data=0,base=p*n/12;
        for(unsigned sample=base;sample<48000*8;sample+=n){
            for(;;){
                unsigned drop=(data%37==2)?350:(data%17==3?264:data%11*8);
                if(data*240+drop>sample)break;
                if(!sound_submit(block,240))return 2;
                ++data;
            }
            memset(out,0,sizeof(out));unsigned before=atomic_load(&written);mix(out,n,100);
            unsigned used=atomic_load(&written)-before;
            if(sample>12000){
                missing+=n-used;
                for(unsigned j=0;j<n;j++)if(out[2*j]>7000||out[2*j]<0||out[2*j+1]>0||out[2*j+1]<-3500)return 3;
                unsigned left=atomic_load(&tail)-atomic_load(&head);
                if(left>tailMax)tailMax=left;lag+=left;ticks++;
            }
        }
        under+=atomic_load(&gaps);
        sound_set(false,70,0);sound_submit(block,240);
        memset(out,0,sizeof(out));mix(out,n,500);
        if(atomic_load(&tail)!=atomic_load(&head))return 4;
        for(unsigned i=0;i<n*2;i++)if(out[i])return 5;
      }
      if(missing||under)return 6;
      printf("period=%u gaps=%u missing=%u lag=%.1f max=%u\n",n,under,missing,(double)lag/(ticks*48),tailMax);
    }
    // 32-bit frames wrap during long sessions. Verify ring accounting,
    // large backlog trimming, mute/unmute between pulls and local fallback.
    unsigned edge=UINT32_MAX-64;
    atomic_store(&head,edge);atomic_store(&tail,edge);
    primed=false;reserve=START_RESERVE;reader_epoch=atomic_load(&epoch);
    sound_set(true,100,UINT64_MAX);
    assert(sound_submit(block,4096));assert(sound_submit(block,4096));
    unsigned lost=atomic_load(&dropped);
    assert(sound_submit(block,240));assert(atomic_load(&dropped)==lost+240);
    mix(out,512,1);
    assert(atomic_load(&tail)-atomic_load(&head)==START_RESERVE);
    assert(out[2*500]==10000 && out[2*500+1]==-5000);
    sound_set(false,70,0);sound_set(true,70,UINT64_MAX);
    memset(out,0,sizeof(out));mix(out,512,2);
    assert(atomic_load(&tail)==atomic_load(&head));
    for(int i=0;i<1024;i++)assert(!out[i]);
    atomic_store(&state,AUDIO_STALLED);
    assert(!sound_submit(block,240));
    return 0;
}
