import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID, randomBytes} from 'node:crypto';
import {createGrantPolicy} from '../src/grant-policy.mjs';
const a=randomUUID(), b=randomUUID();
const consent=(extra={})=>({approved:true,deviceId:a,modelLabel:'Local Model A',scopes:['device_status'],ttlMs:1000,...extra});
const ask=(secret,extra={})=>({secret,deviceId:a,tool:'device_status',...extra});

test('default deny; explicit operator confirmation required',()=>{
  const p=createGrantPolicy();
  assert.equal(p.authorize(ask(randomBytes(32).toString('base64url'))),false);
  for(const c of [undefined,{},consent({approved:false}),consent({approved:'yes'}),consent({deviceId:'*'}),consent({ttlMs:0}),consent({ttlMs:300001}),consent({scopes:[]}),consent({scopes:['device_status','device_status']}),consent({scopes:['execute']}),consent({extra:true})])
    assert.throws(()=>p.issue(c),/consent/);
});
test('grant exact device and tool, not model supplied identities',()=>{
  const p=createGrantPolicy();
  const c=consent(), r=p.issue(c);
  c.scopes.push('list_devices'); c.deviceId=b;
  assert.ok(p.authorize(ask(r.secret)));
  for(const x of [{deviceId:b},{tool:'list_devices'},{tool:'execute'},{tool:'file_read'},{tool:'screen'},{tool:'network_scan'},{modelLabel:'spoofed'},{secret:'fake'}])
    assert.equal(p.authorize(ask(r.secret,x)),false);
  assert.throws(()=>r.grant.scopes.push('list_devices'));
  assert.ok(Object.isFrozen(r.grant));
  assert.ok(!JSON.stringify(r.grant).includes(r.secret));
});
test('expiration boundary and no expired grant resurrection',()=>{
  let t=1000;const p=createGrantPolicy({now:()=>t});
  const {secret,grant}=p.issue(consent());assert.equal(grant.expiresAt,2000);
  t=1999;assert.ok(p.authorize(ask(secret)));
  t=2000;assert.equal(p.authorize(ask(secret)),false);
  t=1001;assert.equal(p.authorize(ask(secret)),false);
  t=3000;assert.equal(p.authorize(ask(secret)),false);
});
test('revocation independent per grant, device-wide revocation and no default after restart',()=>{
  const p=createGrantPolicy();
  const x=p.issue(consent()), y=p.issue(consent({scopes:['list_devices','device_status']})), z=p.issue(consent({deviceId:b}));
  assert.notEqual(x.secret,y.secret);
  assert.equal(p.revoke(x.grant.grantId),true);assert.equal(p.revoke(x.grant.grantId),false);
  assert.equal(p.authorize(ask(x.secret)),false);assert.ok(p.authorize(ask(y.secret,{tool:'list_devices'})));
  assert.equal(p.revokeDevice(a),1);assert.equal(p.authorize(ask(y.secret)),false);
  assert.ok(p.authorize(ask(z.secret,{deviceId:b})));
  assert.equal(createGrantPolicy().authorize(ask(z.secret,{deviceId:b})),false);
});
test('clock failures clear existing grants even before expiration',()=>{
  let t=1000;const p=createGrantPolicy({now:()=>{if(t==='throw')throw new Error('clock');return t;}});
  const {secret}=p.issue(consent({ttlMs:300000}));
  t=999;assert.equal(p.authorize(ask(secret)),false);
  t=1001;assert.equal(p.authorize(ask(secret)),false);
  const x=p.issue(consent());t=NaN;assert.equal(p.authorize(ask(x.secret)),false);
  t=1002;assert.equal(p.authorize(ask(x.secret)),false);
  const y=p.issue(consent());t='throw';assert.equal(p.authorize(ask(y.secret)),false);
  t=1003;assert.equal(p.authorize(ask(y.secret)),false);
});
test('capacity bounded and expired slots reusable',()=>{
  let t=1000;const p=createGrantPolicy({now:()=>t});
  for(let i=0;i<100;i++)p.issue(consent());
  assert.throws(()=>p.issue(consent()),/capacity/);
  t=2000;assert.ok(p.issue(consent()).grant.grantId);
});
