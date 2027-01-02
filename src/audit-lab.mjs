/** Local-lab audit primitive. A hash chain is NOT an authenticated or durable log. */
import { createHash } from 'node:crypto';

export const AUDIT_LIMIT = 1024;
const GENESIS = '0'.repeat(64);
const DOMAIN = 'TapikProbe audit v1\0';
const EVENTS = new Set(['enrollment','rotation','revocation','inventory_read','identity_read','update_verify','modbus_sim_read','consent_check','authorization_check']);
const ACTORS = new Set(['owner','device','model','system']);
const OUTCOMES = new Set(['accepted','denied','failed']);
const FIELDS = ['schema','sequence','timestampMs','event','actor','outcome','previousHash','hash'];
const hex = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const uint = v => Number.isSafeInteger(v) && v >= 0;
const fail = reason => { throw new Error('audit: ' + reason); };

// Require data properties only; no extra fields, symbols, getters or exotic
// objects. Never stringify or copy incoming arbitrary fields into a record.
function exact(o, fields) {
  if (o === null || typeof o !== 'object' ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(o)) ||
      Reflect.ownKeys(o).length !== fields.length) fail('schema');
  const descriptors = Object.getOwnPropertyDescriptors(o);
  for (const field of fields) if (!Object.hasOwn(descriptors,field) ||
      !Object.hasOwn(descriptors[field],'value') || descriptors[field].enumerable !== true) fail('schema');
  return Object.fromEntries(fields.map(k=>[k,descriptors[k].value]));
}
function validateEvent({event,actor,outcome}) {
  if (!EVENTS.has(event) || !ACTORS.has(actor) || !OUTCOMES.has(outcome)) fail('event schema');
}
function hash(r) {
  // Fixed property order and primitive-only fields; scope-separated digest.
  const body = JSON.stringify([r.schema,r.sequence,r.timestampMs,r.event,r.actor,r.outcome,r.previousHash]);
  return createHash('sha256').update(DOMAIN).update(body).digest('hex');
}
function point(sequence, digest) {
  return Object.freeze({schema:1,sequence,hash:digest});
}
function checkpointSchema(input) {
  const c = exact(input,['schema','sequence','hash']);
  if (c.schema !== 1 || !uint(c.sequence) || c.sequence > AUDIT_LIMIT ||
      !hex(c.hash) || (c.sequence === 0 && c.hash !== GENESIS)) fail('checkpoint schema');
  return c;
}
/** Verify bounded records and optionally match an independently trusted anchor.
 * Default anchor requires exact length; when allowing appends, only the prefix
 * through the checkpoint is externally anchored.
 */
export function verifyAudit(records,{checkpoint,allowAfterCheckpoint=false}={}) {
  if (!Array.isArray(records) || records.length > AUDIT_LIMIT || typeof allowAfterCheckpoint !== 'boolean') fail('bounds');
  const anchor = checkpoint === undefined ? undefined : checkpointSchema(checkpoint);
  if (allowAfterCheckpoint && !anchor) fail('checkpoint required');
  if (anchor && (records.length < anchor.sequence || (!allowAfterCheckpoint && records.length !== anchor.sequence))) fail('checkpoint length');
  let previousHash=GENESIS, timestamp=0;
  for(let i=0;i<records.length;i++){
    const r=exact(records[i],FIELDS);
    validateEvent(r);
    if (r.schema !== 1 || r.sequence !== i+1 || !uint(r.timestampMs) ||
        r.timestampMs < timestamp || r.previousHash !== previousHash ||
        !hex(r.hash) || hash(r) !== r.hash) fail('chain');
    if (anchor && r.sequence === anchor.sequence && r.hash !== anchor.hash) fail('checkpoint digest');
    previousHash=r.hash;
    timestamp=r.timestampMs;
  }
  return Object.freeze({status:anchor?'checkpoint-matched':'self-consistent-only',
    checkpoint:point(records.length,previousHash),
    anchoredRecords:anchor?.sequence??0,unanchoredRecords:records.length-(anchor?.sequence??0)});
}

/** In-memory lab-only buffer. Capacity exhaustion fails closed, no silent
 * eviction, no disk/network writes, no automatic logging of callers. */
export function createAuditLog({clock=Date.now}={}) {
  if (typeof clock !== 'function') fail('clock');
  const records=[];
  return Object.freeze({
    append(eventData){
      const event=exact(eventData,['event','actor','outcome']);
      validateEvent(event);
      if(records.length>=AUDIT_LIMIT) fail('capacity');
      const last=records.at(-1), timestampMs=clock();
      if(!uint(timestampMs) || timestampMs<(last?.timestampMs??0)) fail('clock');
      const r={schema:1,sequence:records.length+1,timestampMs,...event,previousHash:last?.hash??GENESIS};
      const finalized=Object.freeze({...r,hash:hash(r)});
      records.push(finalized);
      return finalized;
    },
    snapshot(){return Object.freeze(records.slice());},
    checkpoint(){return point(records.length,records.at(-1)?.hash??GENESIS);}
  });
}
