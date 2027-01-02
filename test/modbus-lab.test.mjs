import test from 'node:test';
import assert from 'node:assert/strict';
import {handleLabFrame, startModbusLab} from '../src/modbus-lab.mjs';

const request = (fn=3, start=0, count=1) => {
  const b = Buffer.from('123400000006010300000001', 'hex');
  b[7] = fn; b.writeUInt16BE(start,8); b.writeUInt16BE(count,10);
  return b;
};
test('fixed holding and input maps, including explicit zero', () => {
  assert.equal(handleLabFrame(request(3,0,2)).toString('hex'),'12340000000701030408fd08ff');
  assert.equal(handleLabFrame(request(4,2,1)).toString('hex'),'1234000000050104020000');
});
test('all non-read function codes denied without changing state', () => {
  for (const f of [1,2,5,6,15,16,22,23,43,127,255]) {
    const result = handleLabFrame(request(f));
    assert.equal(result[7], f|128); assert.equal(result[8],1);
  }
  assert.equal(handleLabFrame(request())[8],2);
});
test('bounds and invalid framing', () => {
  for(const [start,count,code] of [[15,2,2],[65535,1,2],[0,0,3],[0,17,3]]) assert.equal(handleLabFrame(request(3,start,count))[8],code);
  for (const [offset,value] of [[2,1],[4,1],[6,2]]) {
    const b=request(); b[offset]=value;
    assert.equal(handleLabFrame(b),null);
  }
  assert.equal(handleLabFrame(Buffer.alloc(261)),null);
  assert.equal(handleLabFrame(request().subarray(0,6)),null);
  assert.equal(handleLabFrame(Buffer.concat([request(),request()])),null);
});
test('actual loopback TCP synthetic lab and client bounds', async () => {
  const lab=await startModbusLab();
  try {
    assert.deepEqual(await lab.read({functionCode:3,start:0,count:3}),[2301,2303,2299]);
    assert.deepEqual(await lab.read({functionCode:4,start:2,count:2}),[0,100]);
    assert.equal((await lab.read({count:16})).length,16);
    for(const args of [{functionCode:6},{count:17},{start:15,count:2},{start:-1},{start:0.1}]) await assert.rejects(lab.read(args),RangeError);
  } finally { await lab.close(); }
  await assert.rejects(lab.read(),/closed/);
});
