// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const ML=require('../../../apps/moonlight.stream/http/model.js');
const cases=require('./addresses.json');
test('same canonical host and port in the browser and service',()=>{
 for(const [raw,want] of Object.entries(cases.valid)){
  assert.equal(ML.address(raw),want,raw);
  assert.equal(ML.address(want),want,want);
 }
 for(const raw of cases.invalid){
  assert.equal(ML.address(raw),'',raw);
  assert.ok(ML.ipHint(raw));
 }
});
