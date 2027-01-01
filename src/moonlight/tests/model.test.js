// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const ML=require('../../../apps/moonlight.stream/http/model.js');

test('unicast addresses, port bounds and canonical duplicates',()=>{
 for(const a of ['127.0.0.1','192.168.72.12','172.16.0.1:1030','172.31.255.1:65490','10.10.0.20','8.8.8.8','172.32.1.2','100.101.102.103','pc.my-lab.ts.net','fd7a:115c:a1e0::1','[2001:db8::8]:50000'])
  assert.equal(ML.address(a),a);
 assert.equal(ML.address('192.168.1.10:47989'),'192.168.1.10');
 for(const x of [null,'','255.255.255.255','0.0.0.0','224.1.2.3','[::]','192.168.1.01','127.0.0.1:1','10.1.2.3:','10.1.2.3:0','10.2.3.4:65515','10.2.3.4:1031:1','http://10.0.0.1','10.0.0.1/path','10.0.0.1@host','10.0.0.256'])assert.equal(ML.address(x),'');
});

test('preferences repair and version-one migration',()=>{
 assert.deepEqual(ML.normalize(null),ML.defaults);
 assert.equal(ML.normalize({compat:true}).decoder,'compat');
 const prefs=ML.normalize({width:3000,height:4000,volume:900,padOpacity:0,gamepad:'no',codec:'HEVC',kbps:NaN,fps:-1,unknown:42});
 assert.equal(prefs.width,1280);assert.equal(prefs.height,720);assert.equal(prefs.kbps,6000);
 assert.equal(prefs.volume,100);assert.equal(prefs.padOpacity,30);assert.equal(prefs.gamepad,true);
 assert.equal(prefs.codec,'auto');assert.equal(prefs.fps,30);assert.ok(!('unknown' in prefs));
 assert.equal(ML.rate({width:1920,height:1080,fps:60}),24000);
});

test('decoder selection respects browser, host and explicit preferences',()=>{
 const all={h264:true,hevc:true,av1:true},basic={h264:true};
 assert.equal(ML.selectMode({},all,all).codec,'h264');
 assert.equal(ML.selectMode({}, {av1:true},all).codec,'av1');
 assert.equal(ML.selectMode({}, {},basic).compat,true);
 assert.ok(ML.selectMode({decoder:'browser',codec:'hevc'},basic,all).error);
 assert.ok(ML.selectMode({codec:'av1'},basic,all).error);
 assert.ok(ML.selectMode({codec:'av1'},all,basic).error);
 assert.equal(ML.selectMode({codec:'hevc'},basic,all).compat,true);
 assert.equal(ML.selectMode({codec:'hevc'},all,all).compat,false);
 assert.equal(ML.selectMode({decoder:'compat',codec:'hevc'},all,all).compat,true);
 const original=Object.freeze({decoder:'compat',width:1920,height:1200,fps:60,kbps:13000});
 const actual=ML.selectMode(original,basic,all);
 assert.equal(actual.width,1280);assert.equal(actual.height,800);assert.equal(actual.fps,30);assert.ok(actual.needsLimit);
 assert.equal(original.height,1200);
 for(const m of ML.modes){
  for(const fps of [30,60]){
   const r=ML.selectMode({...m,fps,kbps:ML.rate({...m,fps})},all,all);
   assert.deepEqual([r.width,r.height,r.fps,r.compat],[m.width,m.height,fps,false]);
  }
 }
});

test('application order, hidden sessions, favorites, recently used and search',()=>{
 const items=[{title:'Game 12',id:1},{title:'Desk',id:2},{title:'Game 2',id:3},{title:'Orbit',id:4}];
 const meta=ML.profile({stars:[4,4,-1],recent:[3,2,0,4],hidden:[2],label:'A'.repeat(80),direct:3});
 const ids=(filter,current=0,query='')=>ML.library(items,meta,current,filter,query).map(a=>a.id);
 assert.deepEqual(ids('all'),[4,3,1]);assert.deepEqual(ids('all',2),[2,4,3,1]);
 assert.deepEqual(ids('hidden'),[2]);assert.deepEqual(ids('recent'),[3,4]);
 assert.deepEqual(ids('fav'),[4]);assert.deepEqual(ids('all',0,' gaMe '),[3,1]);
 assert.equal(meta.direct,3);assert.equal(meta.label.length,36);
 assert.deepEqual(ML.profile({stars:[true,false,2.5,'5',2147483648]}).stars,[]);
});

test('cursor projection, black bars, cropping and capture clamp',()=>{
 const box={left:0,top:0,width:1920,height:1200};
 const point=(fit,x,y,out=false)=>ML.coords(box,1280,720,fit,x,y,out);
 assert.equal(point('contain',960,59),null);
 assert.deepEqual(point('contain',960,600),[.5,.5]);
 assert.deepEqual(point('contain',0,60),[0,0]);
 assert.deepEqual(point('contain',2111,1800,true),[1,1]);
 const p=point('contain',1275,561);assert.equal(p[0]*1920,1275);assert.equal(p[1]*1080,501);
 assert.ok(Math.abs(point('cover',0,600)[0]-.05)<1e-8);
 assert.deepEqual(point('fill',0,0),[0,0]);
 assert.equal(ML.coords({...box,width:0},100,100,'contain',0,0,true),null);
});

test('parse bounded telemetry, tolerate missing estimates',()=>{
 const r=ML.counters('-1,4,51,120,3,654321,1234,9,1,0,2000,2,1024,3,1,5,7');
 assert.equal(r.host,5.1);assert.equal(r.rtt,-1);assert.equal(r.recovered,9);assert.equal(r.audioFailed,7);
 for(const s of ['bad','1,2,3',Array(17).fill('nan').join(','),Array(17).fill(2**33).join(',')])assert.equal(ML.counters(s),null);
});

test('controller API absence and standard mapping',()=>{
 assert.deepEqual(ML.pads({getGamepads(){throw new Error('unavailable')}}),[]);
 const g={mapping:'standard',connected:true,axes:[0,0],buttons:Array.from({length:16},()=>({pressed:false}))};
 assert.equal(ML.pads({getGamepads:()=>[null,{...g,mapping:''},g,g,g,g,g]}).length,4);
 g.buttons[0].pressed=true;assert.equal(ML.padAction(g),'pick');
 g.buttons[1].pressed=true;assert.equal(ML.padAction(g),'back');
 g.buttons.length=0;g.axes=[.81,0];assert.equal(ML.padAction(g),'ArrowRight');
 g.axes=[.23,0];assert.equal(ML.padAction(g),'');
});
test('compatibility decoding preserves video modes only with an active I420 route',()=>{
 for(const m of ML.modes) for(const fps of [30,60]){
  const prefs={...m,fps,codec:'hevc',decoder:'compat'};
  const caps={h264:true,planar:true},host={hevc:true};
  const raw=ML.selectMode(prefs,caps,host);
  assert.equal(raw.planar,true);assert.equal(raw.compat,true);assert.equal(raw.needsLimit,false);
  assert.deepEqual([raw.width,raw.height,raw.fps],[m.width,m.height,fps]);
  const jpeg=ML.selectMode({...prefs,planar:false},caps,host);
  assert.equal(jpeg.planar,false);assert.equal(jpeg.fps,30);assert.ok(jpeg.height<=1080);
  assert.equal(jpeg.needsLimit,fps>30||m.height>1080);
  assert.equal(ML.selectMode({codec:'h264'},caps,host).planar,false);
 }
});

test('local frame replacement is distinct from sequence gaps and FEC',()=>{
 const base='-1,0,40,600,3,515001,20,1,0,0,0,0,0,0,0,0,0';
 assert.equal(ML.counters(base).omitted,0);
 const updated=ML.counters(base+',7');
 assert.equal(updated.omitted,7);assert.equal(updated.gaps,3);assert.equal(updated.recovered,1);
 for(const invalid of [',-1',',4294967296',',0,1'])assert.equal(ML.counters(base+invalid),null);
});
