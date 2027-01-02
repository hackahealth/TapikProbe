import {createHash, randomBytes, randomUUID, timingSafeEqual} from 'node:crypto';

// Local operator-owned policy primitive. Never expose grant/revoke to the model.
const allowed = new Set(['list_devices','device_status']);
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const labelPattern = /^[\p{L}\p{N} _.-]{1,80}$/u;
const digest = value => createHash('sha256').update(value).digest();
const MAX_TTL_MS = 300000;
const MAX_GRANTS = 100;
const view = g => Object.freeze({grantId:g.grantId,deviceId:g.deviceId,modelLabel:g.modelLabel,
  scopes:Object.freeze([...g.scopes]),issuedAt:g.issuedAt,expiresAt:g.expiresAt});
const exactKeys = (value,keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length===keys.length && keys.every(k=>Object.hasOwn(value,k));

export function createGrantPolicy({now=Date.now}={}) {
  if(typeof now!=='function')throw new Error('Invalid clock');
  const grants=new Map();
  let highWater=-1;
  function checkedNow() {
    let time;
    try{time=now();}catch{grants.clear();throw new Error('Grant clock unavailable; grants discarded');}
    if(!Number.isSafeInteger(time) || time<0 || time>Number.MAX_SAFE_INTEGER-MAX_TTL_MS || time<highWater) {
      grants.clear();throw new Error('Grant clock invalid; grants discarded');
    }
    highWater=time;
    for(const [id,g] of grants)if(g.expiresAt<=time)grants.delete(id);
    return time;
  }
  function issue(consent) {
    // This method is an operator boundary, not a way for a model to assert its own consent.
    if(!exactKeys(consent,['approved','deviceId','modelLabel','scopes','ttlMs']) ||
        consent.approved!==true || typeof consent.deviceId!=='string' || !uuid.test(consent.deviceId) ||
        typeof consent.modelLabel!=='string' || !labelPattern.test(consent.modelLabel) ||
        !Array.isArray(consent.scopes) || !consent.scopes.length || consent.scopes.length>allowed.size ||
        new Set(consent.scopes).size!==consent.scopes.length || !consent.scopes.every(s=>allowed.has(s)) ||
        !Number.isSafeInteger(consent.ttlMs) || consent.ttlMs<1 || consent.ttlMs>MAX_TTL_MS)
      throw new Error('Explicit, valid, narrowly scoped operator consent required');
    const issuedAt=checkedNow();
    if(grants.size>=MAX_GRANTS)throw new Error('Grant capacity reached');
    const secret=randomBytes(32).toString('base64url');
    const grantId=randomUUID();
    const record={grantId,deviceId:consent.deviceId,modelLabel:consent.modelLabel,
      scopes:new Set(consent.scopes),issuedAt,expiresAt:issuedAt+consent.ttlMs,secretHash:digest(secret)};
    grants.set(grantId,record);
    return Object.freeze({grant:view(record),secret});
  }
  function authorize(request) {
    try {
      checkedNow();
      if(!exactKeys(request,['secret','deviceId','tool']) || typeof request.secret!=='string' ||
          !tokenPattern.test(request.secret) || typeof request.deviceId!=='string' ||
          !uuid.test(request.deviceId) || !allowed.has(request.tool)) return false;
      const hash=digest(request.secret);
      let matched;
      for(const g of grants.values()) {
        if(timingSafeEqual(hash,g.secretHash))matched=g;
      }
      return !!matched && matched.deviceId===request.deviceId && matched.scopes.has(request.tool);
    }catch{return false;}
  }
  function revoke(grantId) {
    try{checkedNow();return typeof grantId==='string' && uuid.test(grantId) && grants.delete(grantId);}catch{return false;}
  }
  function revokeDevice(deviceId) {
    try {
      checkedNow();
      if(typeof deviceId!=='string' || !uuid.test(deviceId))return 0;
      let count=0;
      for(const [id,g] of grants)if(g.deviceId===deviceId){grants.delete(id);count++;}
      return count;
    } catch {return 0;}
  }
  return Object.freeze({issue,authorize,revoke,revokeDevice});
}
