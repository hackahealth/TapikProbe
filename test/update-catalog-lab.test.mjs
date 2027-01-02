import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,createHash,randomUUID} from 'node:crypto';
import {canonicalManifest,publicKeyFingerprint,verifyUpdate} from '../src/update-verify.mjs';
import {createUpdateCatalog} from '../src/update-catalog-lab.mjs';

const {publicKey,privateKey}=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
const keyFingerprint=publicKeyFingerprint(publicKey).fingerprint;
const domain=Buffer.from('TapikProbe update manifest v1\0','ascii');
const sha=b=>createHash('sha256').update(b).digest('hex');
const scope=channel=>({publisher:'tapik',channel,platform:'win32-x64'});
const a=randomUUID(),b=randomUUID(),c=randomUUID();
const scopes=[...['stable','beta'].map(channel=>({...scope(channel),publicKey,keyFingerprint})),
  {publisher:'tapik',channel:'stable',platform:'linux-x64',publicKey,keyFingerprint}];
const devices=[
  {deviceId:a,publisher:'tapik',platform:'win32-x64',channels:['stable'],installedVersion:'1.0.0',installedSequence:1},
  {deviceId:b,publisher:'tapik',platform:'win32-x64',channels:['beta'],installedVersion:'1.0.0',installedSequence:1},
  {deviceId:c,publisher:'tapik',platform:'linux-x64',channels:['stable'],installedVersion:'1.0.0',installedSequence:1}
];
function fixture() {
  let time=150;
  return {catalog:createUpdateCatalog({trustedScopes:scopes,devices,now:()=>time}),time:t=>time=t};
}
function signed({channel='stable',version='1.1.0',sequence=2,expiresAt=200,issuedAt=100,platform='win32-x64',...overrides}={},key=privateKey) {
  const bundleBytes=Buffer.from('synthetic '+version);
  const manifestBytes=canonicalManifest({schema:1,publisher:'tapik',component:'agent',channel,platform,version,sequence,
    issuedAt,expiresAt,size:bundleBytes.length,sha256:sha(bundleBytes),...overrides});
  const signature=sign(null,Buffer.concat([domain,manifestBytes]),key);
  return {scope:{publisher:'tapik',channel,platform},manifestBytes,signature,bundleBytes,
    approval:{confirmed:true,manifestSha256:sha(manifestBytes),bundleSha256:sha(bundleBytes)}};
}
const request=(channel='stable',patch={})=>({channel,installedVersion:'1.0.0',installedSequence:1,...patch});
test('signed metadata only, explicit approval, independent device/channel/platform boundaries',()=>{
  const {catalog}=fixture(),stable=signed();
  const offer=catalog.publish(stable);
  assert.equal(offer.status,'offered-only');assert.ok(Object.isFrozen(offer));
  assert.equal(catalog.offerFor(a,request()),offer);
  assert.equal(catalog.offerFor(b,request()),null);
  assert.equal(catalog.offerFor(c,request()),null);
  assert.equal(catalog.offerFor(randomUUID(),request()),null);
  assert.equal(catalog.offerFor(a,request('stable',{deviceId:b})),null);
  assert.equal(catalog.offerFor(a,request('beta')),null);
  assert.equal(catalog.offerFor(a,request('stable',{installedVersion:'0.0.0',installedSequence:0})),null);
  assert.equal(catalog.offerFor(a,request('stable',{installedSequence:2})),null);
  assert.equal(catalog.offerFor(a,request('stable',{installedVersion:'1.1.0'})),null);
  assert.equal(catalog.offerFor(a,request('stable',{installedVersion:'1.1.0-dev'})),null);
  const beta=catalog.publish(signed({channel:'beta'})),linux=catalog.publish(signed({platform:'linux-x64'}));
  assert.equal(catalog.offerFor(b,request('beta')),beta);
  assert.equal(catalog.offerFor(c,request()),linux);
  assert.equal(catalog.offerFor(a,request()),offer);
  assert.equal(catalog.offerFor(a,request('stable',{installedVersion:'1.2.0'})),null);
  // Client can independently verify the signed manifest and known exact artifact.
  assert.equal(verifyUpdate({manifestBytes:Buffer.from(offer.manifestBase64,'base64'),signature:Buffer.from(offer.signatureBase64,'base64'),
    bundleBytes:stable.bundleBytes,policy:{...scope('stable'),component:'agent',publicKey,keyFingerprint,installedVersion:'1.0.0',installedSequence:1},now:150}).sha256,offer.sha256);
  assert.ok(!JSON.stringify(offer).includes('synthetic'));
  assert.ok(!Object.hasOwn(offer,'bundleBytes')&&!Object.hasOwn(offer,'url'));
  stable.manifestBytes.fill(0);stable.signature.fill(0);stable.bundleBytes.fill(0);
  assert.equal(catalog.offerFor(a,request()),offer);
});
test('publish rejects unapproved, tampered, untrusted, duplicate or rollback releases',()=>{
  const {catalog}=fixture(),s=signed();
  for(const input of [{...s,approval:{...s.approval,confirmed:false}},{...s,approval:{...s.approval,bundleSha256:'0'.repeat(64)}},
    {...s,bundleBytes:Buffer.alloc(s.bundleBytes.length)},signed({},other.privateKey),
    {...s,scope:{...s.scope,url:'unsafe'}},signed({component:'hub'}),signed({expiresAt:150}),signed({issuedAt:151})])assert.throws(()=>catalog.publish(input));
  const offer=catalog.publish(s);
  for(const input of [s,signed({version:'1.0.9',sequence:3}),signed({version:'1.2.0',sequence:2})])assert.throws(()=>catalog.publish(input));
  assert.equal(catalog.offerFor(a,request()),offer);
});
test('revocation, expiry and pause deny latest without fallback',()=>{
  const {catalog,time}=fixture();
  const old=catalog.publish(signed({expiresAt:300})),next=catalog.publish(signed({version:'1.2.0',sequence:3,expiresAt:160}));
  assert.equal(catalog.offerFor(a,request()),next);
  time(160);assert.equal(catalog.offerFor(a,request()),null); // older still valid
  const newer=catalog.publish(signed({version:'1.3.0',sequence:4,expiresAt:260}));
  assert.equal(catalog.setPaused(true),true);assert.equal(catalog.offerFor(a,request()),null);
  assert.equal(catalog.setPaused(false),false);assert.equal(catalog.offerFor(a,request()),newer);
  assert.throws(()=>catalog.setPaused('false'));
  assert.equal(catalog.revokeRelease(newer.manifestSha256),true);
  assert.equal(catalog.revokeRelease(newer.manifestSha256),false);
  assert.equal(catalog.offerFor(a,request()),null);
  assert.equal(catalog.revokeRelease(old.manifestSha256),true);
  catalog.publish(signed({version:'1.4.0',sequence:5,expiresAt:260}));
  assert.equal(catalog.revokeDevice(a),true);assert.equal(catalog.offerFor(a,request()),null);
});
test('bounded catalog and fail-closed clock, strict records and owner trust pin',()=>{
  assert.throws(()=>createUpdateCatalog({trustedScopes:[{...scopes[0],keyFingerprint:'0'.repeat(64)}],devices:[devices[0]]}),/pin/);
  assert.throws(()=>createUpdateCatalog({trustedScopes:scopes,devices:[{...devices[0],channels:['stable','stable']}]}));
  assert.throws(()=>createUpdateCatalog({trustedScopes:scopes,devices:[{...devices[0],extra:'bad'}]}));
  const {catalog,time}=fixture();
  for(let i=2;i<=101;i++)catalog.publish(signed({version:'1.1.'+i,sequence:i,expiresAt:300}));
  assert.throws(()=>catalog.publish(signed({version:'1.1.102',sequence:102})),/capacity/);
  assert.equal(catalog.offerFor(a,request()).sequence,101);
  time(149);assert.equal(catalog.offerFor(a,request()),null);
  time(170);assert.equal(catalog.offerFor(a,request()),null);
});
