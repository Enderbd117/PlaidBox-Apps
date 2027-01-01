// SPDX-License-Identifier: AGPL-3.0-or-later
// The screen represents the captured image, not the window or the black bars.
window.StreamControls=class {
 constructor(player){
  this.p=player;
  this.screen=document.querySelector('#screen');
  this.pref=player.settings;
  this.mode=this.pref.mode==='native'?'direct':this.pref.mode;
  this.pad=this.pref.onScreen;
  this.keys=new Set();this.buttons=new Set();this.pointers=new Map();this.mods=new Map();
  this.game=new Map();this.last=new Map();this.sticks=[null,null];this.axes=[0,0,0,0];
  this.captureStops=new Set();this.motors=new Map();this.focused=true;
  this.router=new ML.PadRouter();this.devices=[];this.activeMask=0;this.hostTouch=false;this.updateUI();
  this.events();
 }
 send(...data){if(this.p.live)this.p.send(new Uint8Array(data))}
 xy(tag,x,y){this.send(tag,x>>8,x,y>>8,y)}
 updateUI(){document.querySelector('#player').style.setProperty('--pad',this.pref.padOpacity/100)}
 setButton(button,down){
  if(this.pref.mouseSwap&&button!==2&&button<4)button=4-button;
  if(down===this.buttons.has(button))return;
  down?this.buttons.add(button):this.buttons.delete(button);
  this.send(2,button,Number(down));
 }
 key(vk,down,mods=0){
  if(!vk||vk>255||down===this.keys.has(vk))return;
  down?this.keys.add(vk):this.keys.delete(vk);
  this.send(5,vk,Number(down),mods);
 }
 cancelPointers(){
  for(const [id,a] of this.pointers){
   if(a.native)this.touch(4,a);
   try{if(this.screen.hasPointerCapture(id))this.screen.releasePointerCapture(id)}catch{}
  }
  this.pointers.clear();
  for(const b of this.buttons)this.send(2,b,0);
  this.buttons.clear();
 }
 releaseAll(){
  for(const release of this.captureStops)release();
  for(const k of this.keys)this.key(k,false);
  this.mods.clear();this.cancelPointers();this.game.clear();
  this.resetStick(0);this.resetStick(1);
  for(let i=0;i<4;i++)if(this.activeMask&(1<<i))this.packet(i,this.activeMask,[0,0,0,0,0,0,0]);
  for(const node of document.querySelectorAll('#player .pressed'))node.classList.remove('pressed');
  this.stopMotors();
 }
 modeStep(){
  this.releaseAll();
  const modes=this.hostTouch?['direct','pad','native']:['direct','pad'];
  this.mode=modes[(modes.indexOf(this.mode)+1)%modes.length];
  this.pad=false;
 }
 features(flags){
  this.hostTouch=!!(flags&1);
  if(this.pref.mode==='native'&&this.hostTouch)this.mode='native';
  if(this.pref.mode==='native'&&!this.hostTouch)this.p.toast(ML.t('主机未启用原生多点触控，已使用触屏鼠标'));
  this.p.renderTools();
 }
 position(e,outside){
  const c=this.screen;
  return ML.coords(c.getBoundingClientRect(),c.width,c.height,this.p.fit,e.clientX,e.clientY,outside);
 }
 positionMouse(point){
  if(!point)return;
  this.xy(1,Math.round(point[0]*32766),Math.round(point[1]*32766));
 }
 touch(kind,a,e){
  const [u,v]=a.point,x=Math.round(u*65535),y=Math.round(v*65535);
  const pressure=(kind===1||kind===3)?Math.round(65535*Math.min(1,Math.max(.01,e?.pressure||.5))):0;
  const radius=Math.max(1,Math.min(255,Math.round((e?.width||1)*2550/Math.max(1,this.screen.clientWidth))));
  this.send(9,kind,a.slot,x>>8,x,y>>8,y,pressure>>8,pressure,radius);
 }
 pointer(e){
  if(!this.p.live||document.querySelector('#sheet').open||document.hidden)return;
  const down=e.type==='pointerdown',move=e.type==='pointermove',up=e.type==='pointerup';
  const id=e.pointerId,kind=e.pointerType;
  const direct=this.mode==='direct'||kind==='mouse';
  const native=this.mode==='native'&&this.hostTouch&&kind!=='mouse';
  const point=this.position(e,!down);
  if(down){
   this.focused=true;
   if(this.p.isRibbon()){
    this.p.ribbon(false);
    e.preventDefault();
    return;
   }
   if(this.pointers.size>=10||this.pointers.has(id))return;
   if((direct||native)&&!point)return;
   if(direct&&this.pointers.size)return;
   e.preventDefault();
   this.screen.focus({preventScroll:true});
   try{this.screen.setPointerCapture(id)}catch{return}
   const b=[1,2,3,4,5][e.button]||1;
   let slot=0;
   for(const n of [...this.pointers.values()].map(a=>a.slot).sort((a,b)=>a-b))if(n===slot)slot++;
   const a={native,direct,point,slot,x:e.clientX,y:e.clientY,t:performance.now(),d:0,b};
   this.pointers.set(id,a);
   if(native)this.touch(1,a,e);
   else if(direct){this.positionMouse(point);this.setButton(b,true)}
   else if(this.pointers.size>1)for(const v of this.pointers.values())v.multi=true;
   return;
  }
  const a=this.pointers.get(id);
  if(!a){if(move&&this.focused&&kind==='mouse'&&!this.p.isRibbon())this.positionMouse(this.position(e,false));return}
  if(point)a.point=point;
  if(move){
   const dx=e.clientX-a.x,dy=e.clientY-a.y;
   a.x=e.clientX;a.y=e.clientY;
   a.d+=Math.hypot(dx,dy);
   if(a.native)this.touch(3,a,e);
   else if(a.direct)this.positionMouse(point);
   else if(this.pointers.size>1){
    if([...this.pointers.keys()][0]===id){
     if(Math.abs(dy)>=Math.abs(dx))this.scroll(-dy*3);
     else this.scroll(dx*3,true);
     if(a.d>10)for(const v of this.pointers.values())v.scrolled=true;
    }
   }else if((dx||dy)&&!a.multi){
    const scale=this.pref.sensitivity/100;
    this.xy(3,Math.round(dx*scale),Math.round(dy*scale));
   }
   return;
  }
  this.pointers.delete(id);
  if(a.native)this.touch(up?2:4,a,e);
  else if(a.direct)this.setButton(a.b,false);
  else if(up&&!a.scrolled&&a.d<13&&!this.pointers.size){
   const b=a.multi||performance.now()-a.t>480?3:a.b;
   this.setButton(b,true);this.setButton(b,false);
  }
 }
 scroll(n,h=false){
  const v=Math.min(1920,Math.max(-1920,Math.round(n)));
  if(v)this.send(h?11:4,v>>8,v);
 }
 packet(index,mask,state){
  let [flags,lt,rt,lx,ly,rx,ry]=state;
  if(this.pref.swapAB)flags=(flags&0xfff)|((flags&0x5000)<<1)|((flags&0xa000)>>1);
  const data=[10,index,mask,flags>>8,flags,lt,rt,lx>>8,lx,ly>>8,ly,rx>>8,rx,ry>>8,ry];
  const signature=data.join(',');
  if(this.last.get(index)===signature)return;
  this.last.set(index,signature);
  if(this.p.sendPad)this.p.sendPad(data);else this.send(...data);
 }
 padState(g,i){
  let flags=0,lt=0,rt=0,lx=0,ly=0,rx=0,ry=0;
  if(g){
   const bits=[4096,8192,16384,32768,256,512,0,0,32,16,64,128,1,2,4,8,1024];
   bits.forEach((bit,j)=>{if(g.buttons[j]?.pressed)flags|=bit});
   const axis=j=>{
    const v=Math.min(1,Math.max(-1,g.axes[j]||0)),dead=this.pref.deadzone/100;
    return Math.abs(v)<=dead?0:Math.round(32767*Math.sign(v)*(Math.abs(v)-dead)/(1-dead));
   };
   const trigger=j=>Math.min(255,Math.max(0,Math.round(255*(g.buttons[j]?.value||0))));
   lt=trigger(6);rt=trigger(7);lx=axis(0);ly=-axis(1);rx=axis(2);ry=-axis(3);
  }
  if(i===0&&this.pad){
   for(const flag of this.game.values()){
    if(flag==='LT')lt=255;
    else if(flag==='RT')rt=255;
    else flags|=flag;
   }
   if(this.sticks[0]!==null)[lx,ly]=this.axes;
   if(this.sticks[1]!==null)[rx,ry]=this.axes.slice(2);
  }
  return [flags,lt,rt,lx,ly,rx,ry];
 }
 dispatchPads(){
  if(!this.p.live||this.p.native?.pad&&!this.pad)return;
  let mask=this.pad?1:0;
  this.devices.forEach((g,i)=>{if(g)mask|=1<<i});
  for(let i=0;i<4;i++){
   if(mask&(1<<i))this.packet(i,mask,this.padState(this.devices[i],i));
   else if(this.activeMask&(1<<i)){
    this.packet(i,mask,[0,0,0,0,0,0,0]);this.last.delete(i);
   }
  }
  this.activeMask=mask;
 }
 gamepad(){
  if(!this.p.live||!this.focused||this.p.isRibbon()||document.hidden||document.querySelector('#sheet').open||!document.querySelector('#quickKeys').hidden)return;
  // Native single-player events go straight to the C worker. Retain a
  // slow device refresh only when the browser can relay vibration.
  if(this.p.native?.pad&&!this.pad){
   const now=performance.now();
   if(!this.pref.rumble||now<(this.nextRumbleScan||0))return;
   this.nextRumbleScan=now+275;
  }
  if(this.pref.gamepad){
   const pads=this.router.select(ML.pads(),this.pref);
   const old=this.devices.filter(Boolean).length;
   // Reserve the existing logical slots when another player unplugs.
   this.devices=this.devices.map((g,i)=>{
    const next=pads.find(p=>p.index===g?.index&&p.id===g.id)||null;
    if(g&&!next){this.stopMotor(i);if(this.activeMask&(1<<i))this.packet(i,this.activeMask,[0,0,0,0,0,0,0])}
    return next;
   });
   for(const g of pads){
    if(this.devices.some(v=>v?.index===g.index))continue;
    const slot=this.devices.indexOf(null);
    if(slot>=0)this.devices[slot]=g;else if(this.devices.length<4)this.devices.push(g);
   }
   if(old!==pads.length)this.p.toast(pads.length?ML.t('已连接 {0} 个标准手柄',pads.length):ML.t('外接手柄已断开'));
  }
  this.dispatchPads();
 }
 // GameStream notifies on strength changes. Continue each request until a
 // stop arrives, including holds longer than a single browser effect.
 stopMotor(i){
  const state=this.motors.get(i);
  if(!state)return;
  this.motors.delete(i);
  clearTimeout(state.timer);
  try{state.actuator.reset()?.catch?.(()=>{})}catch{}
 }
 stopMotors(){for(const i of this.motors.keys())this.stopMotor(i)}
 motorReady(i,state){
  return this.p.live&&!this.p.disposed&&this.focused&&!document.hidden&&
   !this.p.isRibbon()&&!document.querySelector('#sheet').open&&
   this.pref.rumble&&this.pref.gamepad&&this.devices[i]?.index===state.slot&&
   this.devices[i]?.id===state.id;
 }
 rumble(value){
  if(typeof value!=='string'||!/^\d,\d{1,5},\d{1,5}$/.test(value))return;
  const [i,strong,weak]=value.split(',').map(Number);
  if(i>3||strong>65535||weak>65535)return;
  if(!strong&&!weak){this.stopMotor(i);return}
  const g=this.devices[i],actuator=g?.vibrationActuator;
  if(!actuator?.playEffect||!actuator?.reset){this.stopMotor(i);return}
  const state={slot:g.index,id:g.id,actuator,strong,weak};
  if(!this.motorReady(i,state)){this.stopMotor(i);return}
  const last=this.motors.get(i);
  if(last){
   if(last.slot===g.index&&last.id===g.id&&last.strong===strong&&last.weak===weak)return;
   // playEffect replaces its predecessor without an extra zero pulse.
   clearTimeout(last.timer);
  }
  this.motors.set(i,state);
  const current=()=>this.motors.get(i)===state;
  const fail=()=>{if(current())this.stopMotor(i)};
  const play=()=>{
   if(!current())return;
   if(!this.motorReady(i,state)){fail();return}
   try{
    const result=actuator.playEffect('dual-rumble',{duration:1700,startDelay:0,
     strongMagnitude:strong/65535,weakMagnitude:weak/65535});
    result?.catch?.(fail);
    // The browser has a bounded lease if JS or the session disappears.
    state.timer=setTimeout(play,1350);
   }catch{fail()}
  };
  play();
 }
 resetStick(i){
  this.sticks[i]=null;
  this.axes[i*2]=this.axes[i*2+1]=0;
  document.querySelector(i?'#axis2 div':'#axis div').style.transform='';
 }
 hold(node,fn){
  const on=this.p.on.bind(this.p);
  let id=null;
  const clear=()=>{
   if(id===null)return;
   const released=id;id=null;
   node.classList.remove('pressed');
   try{if(node.hasPointerCapture(released))node.releasePointerCapture(released)}catch{}
  };
  this.captureStops.add(clear);
  on(node,'pointerdown',e=>{
   if(id!==null||!this.p.live||document.hidden||this.p.isRibbon())return;
   e.preventDefault();
   try{node.setPointerCapture(e.pointerId)}catch{return}
   id=e.pointerId;node.classList.add('pressed');fn(true,e);
  });
  const release=e=>{
   if(id!==e.pointerId)return;
   clear();fn(false,e);
  };
  for(const type of ['pointercancel','pointerup','lostpointercapture'])on(node,type,release);
 }

 events(){
  const on=this.p.on.bind(this.p),$=s=>document.querySelector(s);
  for(const k of ['pointerdown','pointerup','pointermove','pointercancel','lostpointercapture'])on(this.screen,k,e=>this.pointer(e));
  on(this.screen,'wheel',e=>{
   e.preventDefault();
   const scale=e.deltaMode===1?38:e.deltaMode===2?380:1;
   this.scroll(-e.deltaY*scale);this.scroll(e.deltaX*scale,true);
  },{passive:false});
  on($('#player'),'contextmenu',e=>e.preventDefault());
  on(window,'gamepaddisconnected',e=>{
   this.devices.forEach((g,i)=>{if(g&&g.index===e.gamepad.index){
    this.stopMotor(i);
    if(this.activeMask&(1<<i))this.packet(i,this.activeMask,[0,0,0,0,0,0,0]);
    this.devices[i]=null;
   }});
   // The normal poll respects focus, overlays and the selected input.
   // Do not replay cached held states from the other devices here.
   this.gamepad();
  });
  // A finger held over the old viewport must never turn into a click
  // in the resized one. Physical controller ownership stays unchanged.
  on(window,'resize',()=>{
   if(this.pointers.size||this.buttons.size||this.game.size||this.sticks.some(id=>id!==null))this.releaseAll();
  });
  on(window,'blur',()=>{this.focused=false;this.releaseAll()});
  on(window,'focus',()=>{this.focused=true});
  const shortcuts={KeyQ:this.p.confirmQuit,KeyS:()=>this.p.stats(),KeyM:()=>this.p.ribbon(!this.p.isRibbon())};
  for(const k of ['keydown','keyup']){
   on(window,k,e=>{
    if(!this.p.live||$('#sheet').open||e.target.matches('input,textarea,#windowToggle')||e.isComposing)return;
    if(e.type==='keydown'&&e.ctrlKey&&e.shiftKey&&e.altKey&&shortcuts[e.code]){
     e.preventDefault();if(e.repeat)return;
     this.releaseAll();shortcuts[e.code]();return;
    }
    if(e.key==='Escape'&&e.type==='keydown'&&this.p.isRibbon()){this.p.ribbon(false);e.preventDefault();return}
    if(this.p.isRibbon()||e.metaKey||(e.altKey&&e.key==='Tab')||e.key==='F11')return;
    e.preventDefault();if(e.repeat)return;
    const mods=(e.shiftKey?1:0)|(e.ctrlKey?2:0)|(e.altKey?4:0);
    const alt={ShiftLeft:160,ShiftRight:161,ControlLeft:162,ControlRight:163,AltLeft:164,AltRight:165};
    this.key(alt[e.code]||e.keyCode,e.type==='keydown',mods);
   });
  }
  const row=$('#keyRow');row.replaceChildren();
  for(const [name,key,mod] of [['Esc',27],['Tab',9],['Ctrl',162,2],['Alt',164,4],['Shift',160,1],[ML.t('空格'),32],[ML.t('退格'),8],[ML.t('回车'),13],['↑',38],['↓',40],['←',37],['→',39]]){
   const b=document.createElement('button');b.textContent=name;row.appendChild(b);
   this.hold(b,down=>{
    if(mod){if(down)this.mods.set(mod,mod);else this.mods.delete(mod)}
    this.key(key,down,[...this.mods.values()].reduce((a,v)=>a|v,0));
   });
  }
  on($('#textForm'),'submit',e=>{
   e.preventDefault();
   const el=$('#textInput');
   if(el.value)this.send(8,...new TextEncoder().encode(el.value));
   el.value='';el.focus();
  });
  for(const node of document.querySelectorAll('[data-mouse]'))this.hold(node,down=>this.setButton(+node.dataset.mouse,down));
  for(const node of document.querySelectorAll('[data-bit],[data-trigger]')){
   this.hold(node,(down,e)=>{
    const flag=node.dataset.bit?+node.dataset.bit:node.dataset.trigger==='0'?'LT':'RT';
    if(down)this.game.set(e.pointerId,flag);else this.game.delete(e.pointerId);
    this.dispatchPads();
   });
  }
  for(const [i,axis] of [$('#axis'),$('#axis2')].entries()){
   const adjust=e=>{
    if(this.sticks[i]!==e.pointerId)return;
    const r=axis.getBoundingClientRect(),dx=(e.clientX-r.left-r.width/2)/(.31*r.width),dy=(e.clientY-r.top-r.height/2)/(.31*r.height);
    const f=Math.max(Math.hypot(dx,dy),1),x=dx/f,y=dy/f;
    axis.firstElementChild.style.transform='translate('+x*76+'%,'+y*76+'%)';
    this.axes[i*2]=Math.round(x*32767);this.axes[i*2+1]=Math.round(y*-32767);this.dispatchPads();
   };
   on(axis,'pointerdown',e=>{if(this.sticks[i]!==null||this.p.isRibbon()||document.hidden)return;e.preventDefault();try{axis.setPointerCapture(e.pointerId)}catch{return}this.sticks[i]=e.pointerId;adjust(e)});
   on(axis,'pointermove',adjust);
   const reset=e=>{if(this.sticks[i]===e.pointerId){this.resetStick(i);this.dispatchPads()}};
   for(const key of ['pointerup','pointercancel','lostpointercapture'])on(axis,key,reset);
  }
 }
};
