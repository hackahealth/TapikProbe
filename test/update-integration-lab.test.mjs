import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {generateKeyPairSync,sign,createHash,randomUUID} from 'node:crypto';
import {canonicalManifest,publicKeyFingerprint} from '../src/update-verify.mjs';
import {createUpdateCatalog} from '../src/update-catalog-lab.mjs';
import {createAutoStageController} from '../src/auto-update-policy-lab.mjs';
import {reverifyStage} from '../src/update-stage-lab.mjs';

const labTest=(name,fn)=>test(name,{skip:process.platform==='win32'||typeof process.getuid!=='function'||!fs.constants.O_NOFOLLOW},fn);
const sha=b=>createHash('sha256').update(b).digest('hex');
const keys=generateKeyPairSync('ed25519'),keyFingerprint=publicKeyFingerprint(keys.publicKey).fingerprint;
const scope={publisher:'tapik',channel:'stable',platform:'linux-x64'};
const deviceId=randomUUID();
const trust={...scope,component:'agent',publicKey:keys.publicKey,keyFingerprint,installedVersion:'1.0.0',installedSequence:1};
const grant={...scope,component:'agent',keyFingerprint,ownerConfirmed:true,minVersion:'1.1.0',maxVersion:'1.2.0',
 minSequence:2,maxSequence:3,expiresAt:190,windowStart:120,windowEnd:180};
const request={channel:'stable',installedVersion:'1.0.0',installedSequence:1};
function release(version='1.1.0',sequence=2){
  const bundleBytes=Buffer.from('synthetic nonexecutable data '+version);
  const manifestBytes=canonicalManifest({schema:1,...scope,component:'agent',version,sequence,issuedAt:100,expiresAt:200,size:bundleBytes.length,sha256:sha(bundleBytes)});
  const signature=sign(null,Buffer.concat([Buffer.from('TapikProbe update manifest v1\0','ascii'),manifestBytes]),keys.privateKey);
  return {scope,manifestBytes,signature,bundleBytes,approval:{confirmed:true,manifestSha256:sha(manifestBytes),bundleSha256:sha(bundleBytes)}};
}
function fixture(t){
  let now=110;
  const catalog=createUpdateCatalog({trustedScopes:[{...scope,publicKey:keys.publicKey,keyFingerprint}],
    devices:[{deviceId,publisher:'tapik',platform:'linux-x64',channels:['stable'],installedVersion:'1.0.0',installedSequence:1}],now:()=>now});
  const controller=createAutoStageController({trustPolicy:trust,clock:()=>now});
  const dir=fs.mkdtempSync(join(fs.realpathSync(tmpdir()),'tapikprobe-integration-'));fs.chmodSync(dir,0o700);
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  // Trusted orchestrator always requires a fresh offer, then locally provides
  // its exact artifact bytes. No HTTP, download, installer or execute involved.
  function stage(bundleBytes){
    const status=controller.status();
    const offer=catalog.offerFor(deviceId,{...request,installedVersion:status.floorVersion,installedSequence:status.floorSequence});
    if(!offer)return null;
    return controller.autoStage({manifestBytes:Buffer.from(offer.manifestBase64,'base64'),signature:Buffer.from(offer.signatureBase64,'base64'),bundleBytes,directory:dir});
  }
  return {catalog,controller,dir,stage,time:t=>now=t};
}
labTest('fresh signed catalog offer requires local opt-in and exact bytes; stages only',t=>{
  const f=fixture(t),s=release();
  f.catalog.publish(s);
  assert.throws(()=>f.stage(s.bundleBytes),/not active/);
  f.controller.owner.optIn(grant);
  assert.throws(()=>f.stage(s.bundleBytes),/outside maintenance/);
  f.time(130);
  assert.throws(()=>f.stage(Buffer.alloc(s.bundleBytes.length)),/integrity/);
  assert.deepEqual(fs.readdirSync(f.dir),[]);
  const result=f.stage(s.bundleBytes);
  assert.equal(result.status,'auto-staged-only');assert.equal(result.receipt.status,'staged-only');
  assert.equal(result.policyStatus.floorSequence,2);
  assert.deepEqual(fs.readdirSync(f.dir),['verified-update.bin']);
  const envelope=fs.readFileSync(join(f.dir,'verified-update.bin'));
  assert.equal(sha(envelope),result.receipt.envelopeSha256);
  assert.equal(result.receipt.bundleSha256,sha(s.bundleBytes));
  assert.deepEqual(reverifyStage({directory:f.dir,receipt:result.receipt,policy:trust,now:130}),result.receipt);
  assert.equal(f.stage(s.bundleBytes),null);
});
labTest('fresh catalog pause/revocation and independent local pause/revocation deny staging',t=>{
  const f=fixture(t),s=release(),offer=f.catalog.publish(s);
  f.controller.owner.optIn(grant);f.time(130);
  f.catalog.setPaused(true);assert.equal(f.stage(s.bundleBytes),null);f.catalog.setPaused(false);
  f.controller.owner.pause();assert.throws(()=>f.stage(s.bundleBytes),/not active/);f.controller.owner.resume();
  f.catalog.revokeRelease(offer.manifestSha256);assert.equal(f.stage(s.bundleBytes),null);
  const next=release('1.2.0',3);f.catalog.publish(next);
  f.controller.owner.revoke();assert.throws(()=>f.stage(next.bundleBytes),/not active/);
  assert.deepEqual(fs.readdirSync(f.dir),[]);
});
