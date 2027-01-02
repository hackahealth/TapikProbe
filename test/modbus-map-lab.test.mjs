import test from 'node:test';
import assert from 'node:assert/strict';
import {sampleLabMap,validateLabMap} from '../src/modbus-map-lab.mjs';
const field = (changes={})=>({id:'voltage',unitId:1,functionCode:3,address:0,type:'u16',scale:0.1,unit:'V',...changes});
test('typed units, provenance, coherent fixed-table snapshot and valid zero',async()=>{
  const result=await sampleLabMap([field(),field({id:'zero',functionCode:4,address:2,type:'i16',unit:'raw',scale:1}),field({id:'wide',address:0,type:'u32be',scale:1,unit:'raw'}),field({id:'signed',address:1,type:'i32be',scale:-1,unit:'raw'})]);
  assert.equal(result.source,'synthetic-modbus-lab');
  const s=result.samples[0];
  assert.ok(Number.isFinite(Date.parse(s.capturedAt)));
  assert.equal(s.index,1);
  assert.ok(Math.abs(s.readings[0].value-230.1)<1e-10);
  assert.equal(s.readings[1].value,0);
  assert.equal(s.readings[1].rawValue,0);
  assert.equal(s.readings[2].value,2301*65536+2303);
  assert.equal(s.readings[3].value,-(2303*65536+2299));
  assert.deepEqual(s.readings[2].provenance,{source:'synthetic-modbus-lab',unitId:1,functionCode:3,address:0,type:'u32be',scale:1,registers:[2301,2303]});
  assert.ok(Object.isFrozen(s.readings[2].provenance.registers));
});
test('strict map bounds, unit ID, read functions, type, scale and field schema',()=>{
  for(const changes of [{unitId:2},{functionCode:6},{functionCode:16},{address:-1},{address:1.5},{address:16},{address:15,type:'u32be'},{type:'float'},{scale:NaN},{scale:Infinity},{scale:0},{scale:1e7},{scale:1e-7},{unit:'user secret'},{id:'a-b'},{target:'192.0.2.1'}]) assert.throws(()=>validateLabMap([field(changes)]),RangeError);
  assert.throws(()=>validateLabMap([field(),field()]),RangeError);
  assert.throws(()=>validateLabMap([]),RangeError);
  assert.throws(()=>validateLabMap(Array.from({length:9},(_,i)=>field({id:'f'+i}))),RangeError);
  assert.throws(()=>validateLabMap(Array(1)),RangeError);
  const accessor=field();Object.defineProperty(accessor,'unit',{get(){throw new Error('getter invoked')},enumerable:true});assert.throws(()=>validateLabMap([accessor]),RangeError);
});
test('bounded foreground samples, no background and no endpoint options',async()=>{
  const t=performance.now();const result=await sampleLabMap([field()],{iterations:3,intervalMs:100});
  assert.equal(result.samples.length,3); assert.ok(performance.now()-t>=180);
  assert.deepEqual(result.samples.map(s=>s.index),[1,2,3]);
  for(const options of [{iterations:0,intervalMs:100},{iterations:6,intervalMs:100},{iterations:1,intervalMs:1},{iterations:1,intervalMs:1001},{iterations:1,intervalMs:100,target:'192.0.2.1'}]) await assert.rejects(sampleLabMap([field()],options),RangeError);
});
test('validated fields detached from caller input',()=>{
  const data=field();const map=validateLabMap([data]);data.scale=999;
  assert.equal(map[0].scale,0.1);assert.equal(map[0].words,1);assert.ok(Object.isFrozen(map[0]));
});
