// SPDX-License-Identifier: AGPL-3.0-or-later
// Single-origin transport for the local companion. The audio renderer owns
// a MessagePort so a touch paint or a slow video frame cannot stall PCM.
'use strict';
if(self.location.origin!=='http://127.0.0.1:49542')throw new Error('Invalid local origin');
let socket=null,port=null,pending=0,muted=false,closing=false;
function detach(){
 if(port)port.close();
 port=null;pending=0;
}
function open(){
 if(socket||closing)return;
 const s=socket=new WebSocket('ws://127.0.0.1:49542/session');
 s.binaryType='arraybuffer';
 s.onopen=()=>postMessage({kind:'open'});
 s.onclose=()=>{detach();postMessage({kind:'close'});self.close()};
 s.onmessage=({data})=>{
  if(closing)return;
  if(typeof data==='string'){postMessage({kind:'message',data});return}
  if(!data.byteLength)return;
  if(new Uint8Array(data,0,1)[0]===65){
   if(muted||data.byteLength<=1||data.byteLength%4!==1||data.byteLength>23041)return;
   if(port){
    // Bound in-flight frames even when the OS suspends the audio thread.
    if(pending+(data.byteLength-1)/4>9600)return;
    const pcm=data.slice(1);
    pending+=pcm.byteLength/4;
    port.postMessage(pcm,[pcm]);
    return;
   }
  }
  const clock=globalThis.performance;
  const receivedAt=clock?.timeOrigin!=null?clock.timeOrigin+clock.now():undefined;
  postMessage({kind:'message',data,receivedAt},[data]);
 };
}
self.onmessage=({data})=>{
 if(closing)return;
 switch(data.kind){
  case 'start':open();break;
  case 'send':
   if(socket?.readyState===WebSocket.OPEN)socket.send(data.payload);
   break;
  case 'route':{
   detach();
   muted=!!data.muted;
   if(data.port&&!muted){
    const target=port=data.port;
    target.onmessage=e=>{
     if(target===port&&Number.isInteger(e.data)&&e.data>0)pending=Math.max(0,pending-e.data);
    };
   }
   break;
  }
  case 'close':
   closing=true;detach();
   if(socket)socket.close();
   else self.close();
   break;
 }
};
postMessage({kind:'ready'});
