// SPDX-License-Identifier: AGPL-3.0-or-later
// 48 kHz interleaved PCM. The render quantum never waits for a paint,
// a network read or an acknowledgement from the UI thread.
// Four-point cubic interpolation. The normal matched-clock path copies PCM.
function curve(a,b,c,d,t){
 return b+.5*t*(c-a+t*(2*a-5*b+4*c-d+t*(3*(b-c)+d-a)));
}
class MoonSink extends AudioWorkletProcessor {
 constructor(options){
  super();
  this.fast=options?.processorOptions?.lowLatency===true;
  this.capacity=16384;this.q=new Float32Array(this.capacity*2);
  this.starts=0;this.gaps=0;this.skipped=0;this.packets=0;this.elapsed=0;
  // Cumulative counters, including connection startup. Time is counted
  // on the render clock, independently from the browser's UI timer.
  this.frames=0;this.lastGap=-1;this.lastTrim=-1;this.resume=false;
  this.missing=0;this.input=null;this.credit=0;this.reset();
  this.port.onmessage=({data})=>{
   if(data==='clear'){
    this.input?.close();this.input=null;this.credit=0;this.reset();
   }else if(data?.source){
    this.input?.close();
    const source=this.input=data.source;
    this.credit=0;
    source.onmessage=e=>{
     if(this.input!==source)return;
     this.credit+=this.enqueue(e.data);
     if(this.credit>=960){source.postMessage(this.credit);this.credit=0}
    };
   }else this.enqueue(data);
  };
 }
 reset(){
  this.head=0;this.size=0;this.running=false;this.gain=0;this.resume=false;
  // Interactive mode starts with 48 ms, then adapts after real gaps.
  // The stability setting retains the prior 155 ms reserve.
  this.target=this.fast?2304:7440;this.phase=0;this.step=1;
  this.stableAt=this.frames;
  this.desired=this.target-192;this.aim=1;this.sum=0;this.period=0;this.trend=0;
 }
 enqueue(raw){
  if(!raw||!raw.byteLength||raw.byteLength%4||raw.byteLength>23040)return 0;
  const p=new Int16Array(raw),n=p.length>>1;
  // Bound latency after suspend or a burst of late packets. Normal
  // operation never cuts to silence at an arbitrary frame boundary.
  const hard=this.fast?this.target+2880:11040;
  if(this.size+n>hard){
   // Never trim beyond the available old samples. An Opus delivery
   // may itself exceed the short target after a long render interval.
   const keep=this.fast?this.target+960:9024;
   const skip=Math.min(this.size,Math.max(0,this.size+n-keep));
   this.head=(this.head+skip)%this.capacity;
   this.lastTrim=this.frames;
   this.size-=skip;this.skipped+=skip;this.gain=0;this.phase=0;
   this.period=this.sum=0;this.trend=0;this.step=this.aim=1;
  }
  let tail=(this.head+this.size)%this.capacity;
  for(let j=0;j<n;j++){
   this.q[tail*2]=p[j*2]/32768;this.q[tail*2+1]=p[j*2+1]/32768;
   tail=(tail+1)%this.capacity;
  }
  this.size+=n;this.packets++;
  return n;
 }
 process(_,out){
  const [l,r]=out[0];
  const first=this.frames;
  this.frames+=l.length;this.elapsed+=l.length;
  if(this.elapsed>=24000){
   this.elapsed-=24000;
   this.port.postMessage?.({packets:this.packets,queued:this.size,starts:this.starts,gaps:this.gaps,
    skipped:this.skipped,missing:this.missing,frames:first,lastGap:this.lastGap,lastTrim:this.lastTrim,
    direct:!!this.input,target:this.target,ppm:Math.round((this.step-1)*1e6)});
  }
  if(this.fast&&this.running&&this.target>2304&&first-this.stableAt>=48000*12){
   // Retire extra protection slowly. A lower desired value lets clock
   // correction drain old audio without periodic discontinuities.
   this.stableAt=first;
   this.target=Math.max(2304,this.target-768);
   this.desired=this.target-192;
  }
  if(!this.running){
   if(this.size<this.target){
    if(this.resume)this.missing+=l.length;
    return true;
   }
   this.running=true;this.resume=false;this.starts++;
  }
  // The decoder and the audio device run on independent clocks. Control
  // occupancy over many quanta, not at packet boundaries. A small dead
  // band avoids reacting to the normal 5 ms delivery cadence. No samples
  // are invented across a genuinely missing input block.
  this.sum+=this.size*l.length;this.period+=l.length;
  if(this.period>=12000){
   const error=this.sum/this.period-this.desired;
   this.period=this.sum=0;
   this.trend+=.33*(error-this.trend);
   const off=Math.sign(this.trend)*Math.max(0,Math.abs(this.trend)-384);
   this.aim=1+Math.min(.004,Math.max(-.004,off/240000));
  }
  const delta=l.length/48000*.006;
  this.step+=Math.max(-delta,Math.min(delta,this.aim-this.step));
  const ring=this.q,mask=this.capacity-1;
  let h=this.head,n=this.size,t=this.phase;
  for(let i=0;i<l.length;i++){
   if(!n){
    this.running=false;this.gain=0;this.gaps++;this.period=this.sum=0;
    this.lastGap=first+i;this.missing+=l.length-i;this.resume=true;
    // Rebuild the reserve, then track a higher average after an underrun.
    if(this.fast){
     this.target=Math.min(6912,this.target+1152);
     this.desired=this.target-192;this.stableAt=first+i;
    }else{this.target=7440;this.desired=7680}
    this.trend=0;t=0;this.step=this.aim=1;
    break;
   }
   this.gain=Math.min(this.gain+.008,1,n/120);
   let left=ring[h*2],right=ring[h*2+1];
   if(t>0&&n>2){
    // Both stereo lanes use the exact same fractional source position.
    const a=((h-1)&mask)*2,c=((h+1)&mask)*2,d=((h+2)&mask)*2;
    left=curve(ring[a],left,ring[c],ring[d],t);
    right=curve(ring[a+1],right,ring[c+1],ring[d+1],t);
   }
   l[i]=left*this.gain;r[i]=right*this.gain;
   t+=this.step;
   const take=Math.min(n,t|0);
   h=(h+take)&mask;n-=take;t=n?t-take:0;
  }
  this.head=h;this.size=n;this.phase=t;
  return true;
 }
}
registerProcessor('moon-sink',MoonSink);
