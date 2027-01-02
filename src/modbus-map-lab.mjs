// Synthetic read-only map sampling. No target, driver injection, or background task.
import { startModbusLab } from './modbus-lab.mjs';
import { setTimeout as sleep } from 'node:timers/promises';

const MAX_FIELDS = 8;
const WIDTH = Object.freeze({u16: 1, i16: 1, u32be: 2, i32be: 2});
const UNITS = new Set(['raw','V','A','W','kW','Hz','degC','%']);
const FIELDS = ['id','unitId','functionCode','address','type','scale','unit'];
function fail(message) { throw new RangeError(message); }
function dataRecord(value, names) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype) fail('Expected plain record');
  const descriptors = Object.getOwnPropertyDescriptors(value);
  if (Reflect.ownKeys(descriptors).length !== names.length ||
      names.some(k => !Object.hasOwn(descriptors,k) || !Object.hasOwn(descriptors[k],'value'))) fail('Unexpected schema');
  return Object.fromEntries(names.map(k => [k,descriptors[k].value]));
}
export function validateLabMap(map) {
  if (!Array.isArray(map) || map.length < 1 || map.length > MAX_FIELDS) fail('Map field count');
  const ids = new Set();
  const validated = [];
  for (let i=0; i<map.length; i++) {
    const descriptor = Object.getOwnPropertyDescriptor(map,String(i));
    if (!descriptor || !Object.hasOwn(descriptor,'value')) fail('Sparse or accessor map');
    const f = dataRecord(descriptor.value,FIELDS);
    if (typeof f.id !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(f.id) || ids.has(f.id)) fail('Invalid or duplicate field identifier');
    ids.add(f.id);
    if (f.unitId !== 1 || (f.functionCode !== 3 && f.functionCode !== 4)) fail('Only fixed synthetic unit 1 and read functions 03/04');
    if (typeof f.type !== 'string' || !Object.hasOwn(WIDTH,f.type)) fail('Unsupported data type');
    const words = WIDTH[f.type];
    if (!Number.isInteger(f.address) || f.address < 0 || f.address + words > 16) fail('Outside synthetic map');
    if (typeof f.scale !== 'number' || !Number.isFinite(f.scale) || Math.abs(f.scale) < 1e-6 || Math.abs(f.scale) > 1e6) fail('Invalid scale');
    if (typeof f.unit !== 'string' || !UNITS.has(f.unit)) fail('Invalid engineering unit');
    validated.push(Object.freeze({...f,words}));
  }
  return Object.freeze(validated);
}
function decode(words,type) {
  const b = Buffer.alloc(words.length*2);
  words.forEach((v,i)=>b.writeUInt16BE(v,2*i));
  switch(type) {
    case 'u16':return b.readUInt16BE();
    case 'i16':return b.readInt16BE();
    case 'u32be':return b.readUInt32BE();
    case 'i32be':return b.readInt32BE();
    default:throw new Error('Unsupported validated type');
  }
}
function sampleOptions(options) {
  const {iterations,intervalMs} = dataRecord(options,['iterations','intervalMs']);
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > 5) fail('Iterations 1..5');
  if (!Number.isInteger(intervalMs) || intervalMs < 100 || intervalMs > 1000) fail('Interval 100..1000 ms');
  return {iterations,intervalMs};
}
// Reads each required synthetic table once per sample; no address can be supplied for a network target.
export async function sampleLabMap(map, options={iterations:1,intervalMs:100}) {
  const fields = validateLabMap(map);
  const {iterations,intervalMs} = sampleOptions(options);
  const functions = [...new Set(fields.map(f=>f.functionCode))];
  const lab = await startModbusLab();
  const samples = [];
  try {
    for(let i=0; i<iterations; i++) {
      if(i) await sleep(intervalMs);
      const tables = new Map();
      for(const functionCode of functions) tables.set(functionCode,await lab.read({functionCode,start:0,count:16}));
      const capturedAt = new Date().toISOString();
      const readings = fields.map(f=>{
        const registers = Object.freeze(tables.get(f.functionCode).slice(f.address,f.address+f.words));
        const rawValue = decode(registers,f.type);
        const value = rawValue*f.scale;
        return Object.freeze({id:f.id,value,rawValue,unit:f.unit,provenance:Object.freeze({
          source:'synthetic-modbus-lab',unitId:f.unitId,functionCode:f.functionCode,address:f.address,
          type:f.type,scale:f.scale,registers})});
      });
      samples.push(Object.freeze({index:i+1,capturedAt,readings:Object.freeze(readings)}));
    }
    return Object.freeze({source:'synthetic-modbus-lab',samples:Object.freeze(samples)});
  } finally { await lab.close(); }
}
