// SPDX-License-Identifier: AGPL-3.0-only
'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const ML=require('../../../apps/moonlight.stream/http/model.js');
const pkg=require('../../../apps/moonlight.stream/tpkg.json');
const windowSpec=require('../../../apps/moonlight.stream/webapp.json')[pkg.app_id];

test('reuse the existing app bar with no extra display inset',()=>{
 assert.equal(pkg.version,ML.version);
 assert.equal(pkg.app_id,'moonlight.stream');
 assert.equal(pkg.type,'webapp');
 assert.deepEqual(pkg.surfaces,['dock']);
 assert.equal(pkg.runtime.allow_in_drive,false);
 assert.equal(windowSpec.allowInDrive,false);
 assert.equal(windowSpec.disableVideoBlocking,false);
 assert.equal(windowSpec.allowBackgroundAudioWhenDismissed,false);
 assert.equal(windowSpec.canMaximizeAppWindow,true);
 assert.equal(windowSpec.showAppWindowTopBar,true);
 assert.equal(windowSpec.appWindowDefaultOpensToWindowed,false);
 assert.equal(windowSpec.appWindowDefaultOpensToMaximized,true);
 assert.equal(windowSpec.verticalOffsetForTopAppWindowBar,0);
 assert.equal(windowSpec.zoom.default,0);
});

test('touch stays centered when the window changes size and the stream stays at 720p',()=>{
 for(const [left,top,width,height] of [[0,0,1920,1200],[740,60,1180,1040],[0,0,684,480],[108,71,1011,733],[0,0,1920,1200]]){
  const box={left,top,width,height};
  for(const mode of ['contain','cover','fill']){
   const p=ML.coords(box,1280,720,mode,left+width/2,top+height/2,false);
   for(const a of p)assert.ok(Math.abs(a-.5)<1e-6);
  }
  assert.equal(ML.coords(box,1280,720,'contain',left+width/2,top+1,false),null);
 }
});
