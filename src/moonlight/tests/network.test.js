// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {networkAdvice}=require('../../../apps/moonlight.stream/http/model.js');
test('private LAN and Tailscale guidance are separate',()=>{
 const fail={stage:'tcp',reason:'timeout',relation:'same',base:47989,ok:false,tcp:false,tun:false};
 assert.match(networkAdvice(fail),/同一网段/);
 assert.doesNotMatch(networkAdvice(fail),/Tailscale/);
 assert.match(networkAdvice({...fail,relation:'different'}),/不同网段/);
 assert.match(networkAdvice({...fail,relation:'self'}),/车机本身/);
 assert.match(networkAdvice({...fail,overlay:true}),/Tailscale/);
 assert.match(networkAdvice({...fail,overlay:true,tun:true}),/在线状态/);
 assert.match(networkAdvice({...fail,reason:'refused'}),/拒绝/);
 assert.match(networkAdvice({...fail,reason:'denied'}),/权限/);
});
test('diagnostic labels follow the last completed step',()=>{
 assert.match(networkAdvice({stage:'dns'}),/名称解析/);
 assert.match(networkAdvice({stage:'tls',tcp:true}),/证书/);
 assert.match(networkAdvice({stage:'serverinfo',tcp:true}),/TCP 已经连通/);
 assert.doesNotMatch(networkAdvice({stage:'serverinfo',tcp:true,ok:true}),/无法|失败/);
 assert.match(networkAdvice({stage:'tcp',base:47990}),/管理网页/);
});
