/** Offline in-process operator release catalog. No network or artifact storage. */
import {createHash} from 'node:crypto';
import {verifyUpdate,publicKeyFingerprint} from './update-verify.mjs';
const HEX=/^[a-f0-9]{64}$/, UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CHANNELS=['stable','beta'], PLATFORMS=['win32-x64','linux-x64','linux-arm64'];
const MAX_RELEASES=100, MAX_DEVICES=100, MAX_SCOPES=6;
const fail=reason=>{throw new Error('update catalog: '+reason);};
const uint=n=>Number.isSafeInteger(n)&&n>=0;
const version=v=>typeof v==='string'&&/^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(v);
const publisher=p=>typeof p==='string'&&/^[a-z0-9][a-z0-9.-]{0,63}$/.test(p);
const sha=b=>createHash('sha256').update(b).digest('hex');
function exact(o,fields) {
  if(!o||Object.getPrototypeOf(o)!==Object.prototype||Reflect.ownKeys(o).length!==fields.length)fail('schema');
  const ds=Object.getOwnPropertyDescriptors(o);
  if(fields.some(k=>!Object.hasOwn(ds,k)||!Object.hasOwn(ds[k],'value')||!ds[k].enumerable))fail('schema');
  return Object.fromEntries(fields.map(k=>[k,ds[k].value]));
}
function array(input,max) {
  if(!Array.isArray(input)||input.length<1||input.length>max||Reflect.ownKeys(input).length!==input.length+1)fail('array bounds');
  return Array.from({length:input.length},(_,i)=>{
    const d=Object.getOwnPropertyDescriptor(input,String(i));
    if(!d||!Object.hasOwn(d,'value'))fail('array data');
    return d.value;
  });
}
function cmpVersion(a,b) {
  if(!version(a)||!version(b))fail('version');
  const x=a.split('.').map(Number),y=b.split('.').map(Number);
  for(let i=0;i<3;i++)if(x[i]!==y[i])return Math.sign(x[i]-y[i]);
  return 0;
}
const scopeKey=({publisher,channel,platform})=>[publisher,channel,platform].join('|');
function scopeFields(o) {
  if(!publisher(o.publisher)||!CHANNELS.includes(o.channel)||!PLATFORMS.includes(o.platform))fail('scope');
  return o;
}

/**
 * trustedScopes/devices are owner-local configuration, supplied independently
 * of release inputs. The API does not authenticate callers: offerFor() takes
 * the verified enrolled device ID from the trusted caller, separately from
 * the client request. Never expose the owner methods or trust a client ID.
 */
export function createUpdateCatalog({trustedScopes,devices,now=()=>Math.floor(Date.now()/1000)}={}) {
  if(typeof now!=='function')fail('clock');
  const trust=new Map(),deviceScope=new Map(),latest=new Map(),releases=new Map();
  let paused=false,highWater=-1,clockFailed=false;
  for(const entry of array(trustedScopes,MAX_SCOPES)) {
    const p=scopeFields(exact(entry,['publisher','channel','platform','publicKey','keyFingerprint']));
    if(typeof p.keyFingerprint!=='string'||!HEX.test(p.keyFingerprint))fail('trust pin');
    const {key,fingerprint}=publicKeyFingerprint(p.publicKey);
    if(fingerprint!==p.keyFingerprint||trust.has(scopeKey(p)))fail('trust pin or duplicate scope');
    trust.set(scopeKey(p),Object.freeze({...p,publicKey:key,component:'agent',installedVersion:'0.0.0',installedSequence:0}));
  }
  for(const entry of array(devices,MAX_DEVICES)) {
    const d=exact(entry,['deviceId','publisher','platform','channels','installedVersion','installedSequence']);
    if(typeof d.deviceId!=='string'||!UUID.test(d.deviceId)||deviceScope.has(d.deviceId)||!publisher(d.publisher)||
      !PLATFORMS.includes(d.platform)||!version(d.installedVersion)||!uint(d.installedSequence))fail('device policy');
    const channels=array(d.channels,CHANNELS.length);
    if(new Set(channels).size!==channels.length||channels.some(channel=>!CHANNELS.includes(channel)||!trust.has(scopeKey({...d,channel}))))fail('device channel policy');
    deviceScope.set(d.deviceId,Object.freeze({...d,channels:Object.freeze(channels)}));
  }
  function clock() {
    if(clockFailed)fail('clock held');
    let t;
    try{t=now();}catch{clockFailed=true;fail('clock unavailable');}
    if(!uint(t)||t<highWater){clockFailed=true;fail('clock invalid');}
    highWater=t;return t;
  }
  function publish(input) {
    const p=exact(input,['scope','manifestBytes','signature','bundleBytes','approval']);
    const scope=scopeFields(exact(p.scope,['publisher','channel','platform']));
    const policy=trust.get(scopeKey(scope));
    if(!policy)fail('untrusted scope');
    if(releases.size>=MAX_RELEASES)fail('catalog capacity');
    const t=clock();
    if(!Buffer.isBuffer(p.manifestBytes)||p.manifestBytes.length<1||p.manifestBytes.length>4096||
      !Buffer.isBuffer(p.signature)||p.signature.length!==64||!Buffer.isBuffer(p.bundleBytes)||
      p.bundleBytes.length<1||p.bundleBytes.length>128*1024*1024)fail('input bounds');
    // Signed exact bytes are authenticated before indexing or publication.
    const manifestBytes=Buffer.from(p.manifestBytes),signature=Buffer.from(p.signature),bundleBytes=Buffer.from(p.bundleBytes);
    const verified=verifyUpdate({manifestBytes,signature,bundleBytes,policy,now:t});
    const manifestSha256=sha(manifestBytes);
    const approval=exact(p.approval,['confirmed','manifestSha256','bundleSha256']);
    if(approval.confirmed!==true||approval.manifestSha256!==manifestSha256||approval.bundleSha256!==verified.sha256)fail('matching explicit approval required');
    const k=scopeKey(scope),previous=latest.get(k);
    if(releases.has(manifestSha256)||previous&&(verified.sequence<=previous.offer.sequence||cmpVersion(verified.version,previous.offer.version)<=0))fail('immutable monotonic release required');
    const offer=Object.freeze({status:'offered-only',publisher:verified.publisher,component:verified.component,channel:verified.channel,
      platform:verified.platform,version:verified.version,sequence:verified.sequence,issuedAt:verified.issuedAt,expiresAt:verified.expiresAt,
      size:verified.size,sha256:verified.sha256,manifestSha256,keyFingerprint:verified.keyFingerprint,
      manifestBase64:manifestBytes.toString('base64'),signatureBase64:signature.toString('base64')});
    // Retain metadata and signature only, not mutable raw artifact bytes.
    const record={offer,revoked:false};releases.set(manifestSha256,record);latest.set(k,record);
    return offer;
  }
  function offerFor(authorizedDeviceId,request) {
    try {
      const t=clock(),d=deviceScope.get(authorizedDeviceId);
      const q=exact(request,['channel','installedVersion','installedSequence']);
      if(paused||!d||!d.channels.includes(q.channel)||!version(q.installedVersion)||!uint(q.installedSequence)||
        cmpVersion(q.installedVersion,d.installedVersion)<0||q.installedSequence<d.installedSequence)return null;
      const record=latest.get(scopeKey({...d,channel:q.channel}));
      if(!record||record.revoked)return null;
      const o=record.offer;
      if(t<o.issuedAt||t>=o.expiresAt||o.sequence<=q.installedSequence||cmpVersion(o.version,q.installedVersion)<=0)return null;
      // No previous-version or alternate-channel fallback when latest is unusable.
      return o;
    } catch {return null;}
  }
  function revokeRelease(manifestSha256) {
    if(typeof manifestSha256!=='string'||!HEX.test(manifestSha256))return false;
    const record=releases.get(manifestSha256);
    if(!record||record.revoked)return false;
    record.revoked=true;return true;
  }
  function revokeDevice(deviceId){return typeof deviceId==='string'&&deviceScope.delete(deviceId);}
  function setPaused(value){if(typeof value!=='boolean')fail('explicit boolean pause required');paused=value;return paused;}
  return Object.freeze({publish,offerFor,revokeRelease,revokeDevice,setPaused});
}
