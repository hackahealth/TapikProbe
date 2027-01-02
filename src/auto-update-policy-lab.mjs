/** Local-only automatic verified staging policy. Never installs or fetches. */
import {publicKeyFingerprint} from './update-verify.mjs';
import {previewStage,stageUpdate,reverifyStage} from './update-stage-lab.mjs';

const DAYS=24*3600;
const FIELDS=['publisher','component','channel','platform','keyFingerprint'];
const TRUST=[...FIELDS,'publicKey','installedVersion','installedSequence'];
const GRANT=['ownerConfirmed',...FIELDS,'minVersion','maxVersion','minSequence','maxSequence','expiresAt','windowStart','windowEnd'];
const FAIL=reason=>{throw new Error('automatic update staging: '+reason);};
const uint=n=>Number.isSafeInteger(n)&&n>=0;
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
function data(o,fields){
  if(!o||![Object.prototype,null].includes(Object.getPrototypeOf(o))||Reflect.ownKeys(o).length!==fields.length)FAIL('schema');
  const ds=Object.getOwnPropertyDescriptors(o);
  if(fields.some(k=>!Object.hasOwn(ds,k)||!Object.hasOwn(ds[k],'value')||!ds[k].enumerable))FAIL('schema');
  return Object.fromEntries(fields.map(k=>[k,ds[k].value]));
}
function version(v){
  if(typeof v!=='string'||!/^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(v))FAIL('version');
  return v.split('.').map(Number);
}
function compare(a,b){const x=version(a),y=version(b);for(let i=0;i<3;i++){if(x[i]!==y[i])return x[i]<y[i]?-1:1;}return 0;}
/** Caller must authenticate local device owner before invoking optIn,
 * pause/resume/revoke. Never expose those methods to a server or model.
 * Entire state is ephemeral; restart returns disabled.
 */
export function createAutoStageController({trustPolicy,clock=()=>Math.floor(Date.now()/1000)}){
  const trust=data(trustPolicy,TRUST);
  if(typeof clock!=='function'||typeof trust.publisher!=='string'||!/^[a-z0-9][a-z0-9.-]{0,63}$/.test(trust.publisher)||
     !['hub','agent'].includes(trust.component)||!['stable','beta'].includes(trust.channel)||
     !['win32-x64','linux-x64','linux-arm64'].includes(trust.platform)||!hex(trust.keyFingerprint)||
     !uint(trust.installedSequence))FAIL('local trust policy');
  version(trust.installedVersion);
  const key=publicKeyFingerprint(trust.publicKey);
  if(key.fingerprint!==trust.keyFingerprint)FAIL('trust pin');
  const policy=Object.freeze({...trust,publicKey:key.key});
  let state='disabled', grant, lastTime=0, floorVersion=trust.installedVersion, floorSequence=trust.installedSequence;
  function now(){
    let t;try{t=clock();}catch{state='blocked';FAIL('clock');}
    if(!uint(t)||t<lastTime){state='blocked';FAIL('clock');}lastTime=t;return t;
  }
  function inWindow(t){
    if(t>=grant.expiresAt||t>=grant.windowEnd){state='expired';FAIL('expired');}
    if(t<grant.windowStart)FAIL('outside maintenance window');
  }
  function currentPolicy(){return {...policy,installedVersion:floorVersion,installedSequence:floorSequence};}
  const owner=Object.freeze({
    optIn(proposal){
      if(state!=='disabled')FAIL('opt-in already used or unavailable');
      const p=data(proposal,GRANT),t=now();
      if(p.ownerConfirmed!==true||FIELDS.some(k=>p[k]!==policy[k])||
        !uint(p.minSequence)||!uint(p.maxSequence)||p.minSequence<=floorSequence||p.maxSequence<p.minSequence||
        !uint(p.expiresAt)||!uint(p.windowStart)||!uint(p.windowEnd)||
        p.expiresAt<=t||p.expiresAt-t>30*DAYS||p.windowStart<t||p.windowEnd<=p.windowStart||
        p.windowEnd>p.expiresAt||p.windowEnd-p.windowStart>7*DAYS||
        compare(p.minVersion,floorVersion)<=0||compare(p.maxVersion,p.minVersion)<0)FAIL('owner opt-in scope');
      grant=Object.freeze({...p});state='active';
      return status();
    },
    pause(){if(state!=='active')FAIL('not active');state='paused';return status();},
    resume(){if(state!=='paused')FAIL('not paused');const t=now();if(t>=grant.expiresAt||t>=grant.windowEnd){state='expired';FAIL('expired');}state='active';return status();},
    revoke(){state='revoked';grant=undefined;return status();}
  });
  function status(){return Object.freeze({status:state,floorVersion,floorSequence,
    expiresAt:grant?.expiresAt??null,windowStart:grant?.windowStart??null,windowEnd:grant?.windowEnd??null});}
  function autoStage(candidate){
    if(state!=='active')FAIL('not active');
    // No remote policy, confirmation, clock, URL, path-to-artifact or grant
    // overrides accepted. directory is chosen by trusted local caller only.
    const input=data(candidate,['manifestBytes','signature','bundleBytes','directory']),t=now();inWindow(t);
    const p=currentPolicy(), preview=previewStage({...input,policy:p,now:t});
    if(preview.sequence<grant.minSequence||preview.sequence>grant.maxSequence||
       compare(preview.version,grant.minVersion)<0||compare(preview.version,grant.maxVersion)>0)FAIL('outside owner version/sequence scope');
    const beforeStage=now();inWindow(beforeStage);
    let receipt;
    try{
      receipt=stageUpdate({...input,policy:p,now:beforeStage,approval:{confirmed:true,manifestSha256:preview.manifestSha256,bundleSha256:preview.bundleSha256}});
      const afterStage=now();inWindow(afterStage);
      reverifyStage({directory:input.directory,receipt,policy:p,now:afterStage});
    }catch{
      // Publication outcome could be ambiguous after an IO error; fail closed,
      // never retry automatically or claim success. Owner investigates locally.
      state='blocked';FAIL('staging incomplete or unverified');
    }
    floorVersion=receipt.version;floorSequence=receipt.sequence;
    return Object.freeze({status:'auto-staged-only',receipt,policyStatus:status()});
  }
  return Object.freeze({owner,status,autoStage});
}
