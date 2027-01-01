// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const src=name=>fs.readFileSync(path.join(__dirname,'../../../apps/moonlight.stream/http',name),'utf8');
const root='127.0.0.1:49542';
function setup(origin='http://'+root){
 const sockets=[],messages=[];
 class WS {
  static OPEN=1;
  constructor(url){this.url=url;this.sent=[];sockets.push(this)}
  send(data){this.sent.push(data)}
  close(){this.didClose=true;this.onclose()}
 }
 const self={location:{origin},close(){this.ended=true}};
 vm.runInNewContext(src('link.js'),{self,WebSocket:WS,postMessage:x=>messages.push(x)});
 const tell=(kind,args={})=>self.onmessage({data:{kind,...args}});
 return {self,sockets,tell,messages};
}
function fakePort(){
 return {pcm:[],postMessage(pcm,list){assert.equal(list[0],pcm);this.pcm.push(pcm)},close(){this.closed=true}};
}
function frame(tag,bytes){
 const v=new Uint8Array(bytes+1);v[0]=tag;return v.buffer;
}
test('private media worker rejects foreign origins and opens only one session',()=>{
 assert.throws(()=>setup('http://127.0.0.1:8888'),/origin/);
 const {tell,messages,self,sockets}=setup();
 assert.equal(messages.pop().kind,'ready');
 tell('start');tell('start');assert.equal(sockets.length,1);
 const [s]=sockets;
 assert.equal(s.url,'ws://'+root+'/session');assert.equal(s.binaryType,'arraybuffer');
 tell('send',{payload:'ignored'});assert.equal(s.sent.length,0);
 s.readyState=1;s.onopen();tell('send',{payload:'control'});
 assert.equal(messages.shift().kind,'open');assert.deepEqual(s.sent,['control']);
 for(const data of ['status',frame(86,901),frame(65,960)]){
  s.onmessage({data});assert.equal(messages.shift().data,data);
 }
 tell('close');assert.ok(s.didClose&&self.ended);
 assert.equal(messages.shift().kind,'close');
 tell('start');assert.equal(sockets.length,1);
});
test('PCM path bounds suspended audio, rejects malformed packets, ignores retired ports and clears mute',()=>{
 const {tell,messages,sockets}=setup();
 tell('start');const [s]=sockets;
 const push=n=>s.onmessage({data:frame(65,n)});
 const first=fakePort(),second=fakePort();
 tell('route',{port:first});
 for(const n of [0,1,2,3,23044])push(n);
 assert.equal(first.pcm.length,0);
 for(let i=0;i<120;i++)push(960);
 assert.equal(first.pcm.length,40);
 assert.ok(first.pcm.every(b=>b.byteLength===960));
 first.onmessage({data:960});
 for(let i=0;i<9;i++)push(960);
 assert.equal(first.pcm.length,44);
 tell('route',{muted:true});push(960);
 assert.ok(first.closed);
 assert.equal(messages.length,1);
 tell('route',{port:second,muted:false});
 for(let i=0;i<40;i++)push(960);
 first.onmessage({data:9600});push(960);
 assert.equal(second.pcm.length,40);
 tell('route',{muted:false});assert.ok(second.closed);
 push(960);assert.equal(messages.pop().data.byteLength,961);
 tell('close');
});
test('worklet acknowledges only its current stereo source and flushes all queued samples on mute',()=>{
 let Sink;
 class Fake {constructor(){this.port={}}}
 vm.runInNewContext(src('audio.js'),{AudioWorkletProcessor:Fake,registerProcessor:(_,type)=>{Sink=type}});
 const sink=new Sink(),p=()=>({acks:[],postMessage(n){this.acks.push(n)},close(){this.closed=true}});
 const a=p(),b=p(),tick=port=>port.onmessage({data:new ArrayBuffer(960)});
 sink.port.onmessage({data:{source:a}});
 for(let i=0;i<7;i++)tick(a);
 assert.deepEqual(a.acks,[960]);assert.equal(sink.size,1680);
 sink.port.onmessage({data:'clear'});
 assert.ok(a.closed);assert.equal(sink.size,0);
 sink.port.onmessage({data:{source:b}});
 tick(a);assert.equal(sink.size,0);
 for(let i=0;i<4;i++)tick(b);
 assert.deepEqual(b.acks,[960]);assert.equal(sink.size,960);
});

function appfixture(){
 const all=[],fallback=[],timers=new Map();
 class WebSocket{
  static CONNECTING=0;static OPEN=1;static CLOSING=2;static CLOSED=3;
  constructor(){fallback.push(this)}
  send(v){this.last=v}
  close(){this.onclose()}
 }
 class Worker{
  constructor(){all.push(this);this.calls=[]}
  postMessage(cmd){this.calls.push(cmd)}
  terminate(){this.stopped=true}
 }
 const body=src('app.js').split('function localSession(){')[1].split('function connect(){')[0];
 const create=vm.runInNewContext('(function localSession(){'+body+')',{
  WebSocket,Worker,MessageChannel:function(){},root,
  setTimeout:(f,t)=>{timers.set(t,f);return t},clearTimeout:k=>timers.delete(k)
 });
 const client=create();let closed=0;client.onclose=()=>closed++;
 return {client,fallback,timers,worker:all[0],closed:()=>closed};
}
test('worker timeout selects one legacy socket without a stranded media channel',()=>{
 const {client,fallback,timers,worker,closed}=appfixture();
 timers.get(2200)();assert.ok(worker.stopped);
 assert.equal(fallback.length,1);fallback[0].onopen();
 client.send('test');assert.equal(fallback[0].last,'test');
 assert.equal(client.route({},false),false);
 client.close();client.close();
 assert.equal(closed(),1);assert.equal(timers.size,0);
});
test('a running worker is never silently replaced by a second stream',()=>{
 const {client,worker,fallback,closed,timers}=appfixture();
 worker.onmessage({data:{kind:'ready'}});
 worker.onmessage({data:{kind:'open'}});
 assert.equal(client.route({},false),true);client.send('x');
 assert.deepEqual(worker.calls.map(v=>v.kind),['start','route','send']);
 worker.onerror({preventDefault(){}});
 assert.ok(worker.stopped);assert.equal(closed(),1);
 assert.equal(fallback.length,0);assert.equal(timers.size,0);
 assert.throws(()=>client.send('x'),/Closed/);
});
test('fast close and late worker termination release exactly once',()=>{
 for(const open of [false,true]){
  const {client,worker,closed,timers}=appfixture();
  if(open)worker.onmessage({data:{kind:'ready'}});
  client.close();
  if(open)timers.get(850)();
  worker.onmessage({data:{kind:'close'}});
  assert.equal(closed(),1);assert.ok(worker.stopped);assert.equal(timers.size,0);
 }
});

test('every packaged page asset is installed into the private directory and explicitly served',()=>{
 const app=path.join(__dirname,'../../../apps/moonlight.stream');
 const expected=fs.readdirSync(path.join(app,'http')).sort();
 const launcher=fs.readFileSync(path.join(app,'service/run'),'utf8');
 const handler=fs.readFileSync(path.join(__dirname,'../src/companion/main.go'),'utf8');
 const installed=launcher.match(/for name in (index\.html [^;\n]+); do/)[1].split(/\s+/).sort();
 const served=handler.match(/case ("index\.html"[^\n]+):/)[1].split(',').map(s=>JSON.parse(s.trim())).sort();
 assert.ok(expected.includes('link.js')&&expected.includes('audio.js'));
 assert.deepEqual(installed,expected,'runtime must include the worker and the worklet');
 assert.deepEqual(served,expected,'serve only explicitly deployed assets');
});
