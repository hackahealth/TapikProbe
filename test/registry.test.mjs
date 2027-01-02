import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { createHub } from '../src/hub.mjs';
import { createRegistry } from '../src/registry.mjs';

const adminToken=randomBytes(32).toString('base64url');
async function openHub(file,now=Date.now) {
  const server=createHub({adminToken,registryFile:file,now});
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  return {
    async call(path,method='GET',token,body) {
      const headers={};
      if(token) headers.Authorization='Bearer '+token;
      if(body!==undefined) headers['Content-Type']='application/json';
      const res=await fetch('http://127.0.0.1:'+server.address().port+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
      return [res.status,await res.json()];
    },
    close:()=>new Promise((resolve,reject)=>server.close(e=>e?reject(e):resolve()))
  };
}
function dir(t) {
  const d=mkdtempSync(join(tmpdir(),'tapikprobe-test-'));
  t.after(()=>rmSync(d,{recursive:true,force:true}));
  return join(d,'registry.sqlite');
}

test('enrollment, expiration, rotation and revocation survive actual Hub restarts',async t=>{
  const file=dir(t); let now=1000; let h=await openHub(file,()=>now);
  try {
    const [s,{invitation}]=await h.call('/v1/invitations','POST',adminToken,{label:'Lab PC'});
    assert.equal(s,201);
    const [s2,{invitation:otherInvite}]=await h.call('/v1/invitations','POST',adminToken,{label:'Other PC'});
    assert.equal(s2,201);
    await h.close(); h=await openHub(file,()=>now);
    const [es,enrolled]=await h.call('/v1/enroll','POST',invitation);
    assert.equal(es,201);
    assert.equal((await h.call('/v1/enroll','POST',invitation))[0],401);
    await h.close(); h=await openHub(file,()=>now);
    assert.deepEqual(await h.call('/v1/device/self','GET',enrolled.deviceToken),[200,{device:enrolled.device}]);
    assert.equal((await h.call('/v1/device/self/rotate','POST',adminToken))[0],401);
    const [rs,rotated]=await h.call('/v1/device/self/rotate','POST',enrolled.deviceToken);
    assert.equal(rs,200); assert.deepEqual(rotated.device,enrolled.device);
    assert.notEqual(rotated.deviceToken,enrolled.deviceToken);
    assert.equal((await h.call('/v1/device/self','GET',enrolled.deviceToken))[0],401);
    assert.equal((await h.call('/v1/device/self/rotate','POST',enrolled.deviceToken))[0],401);
    assert.deepEqual(await h.call('/v1/devices','GET',adminToken),[200,{devices:[enrolled.device]}]);
    now+=600001;
    await h.close(); h=await openHub(file,()=>now);
    assert.equal((await h.call('/v1/enroll','POST',otherInvite))[0],401);
    assert.equal((await h.call('/v1/device/self','GET',rotated.deviceToken))[0],200);
    const dbBytes=readFileSync(file);
    for (const raw of [adminToken,invitation,otherInvite,enrolled.deviceToken,rotated.deviceToken]) assert.equal(dbBytes.includes(raw),false);
    assert.equal((await h.call('/v1/devices/'+enrolled.device.id,'DELETE',adminToken))[0],200);
    await h.close(); h=await openHub(file,()=>now);
    assert.equal((await h.call('/v1/device/self','GET',rotated.deviceToken))[0],401);
    assert.deepEqual(await h.call('/v1/devices','GET',adminToken),[200,{devices:[]}]);
  } finally { await h.close(); }
});

test('two Hub connections cannot redeem or rotate the same credential twice',async t=>{
  const file=dir(t), a=await openHub(file), b=await openHub(file);
  try {
    const [,{invitation}]=await a.call('/v1/invitations','POST',adminToken,{label:'Device'});
    const results=await Promise.all([a.call('/v1/enroll','POST',invitation),b.call('/v1/enroll','POST',invitation)]);
    assert.deepEqual(results.map(x=>x[0]).sort(),[201,401]);
    const deviceToken=results.find(x=>x[0]===201)[1].deviceToken;
    const rotations=await Promise.all([a.call('/v1/device/self/rotate','POST',deviceToken),b.call('/v1/device/self/rotate','POST',deviceToken)]);
    assert.deepEqual(rotations.map(x=>x[0]).sort(),[200,401]);
    const next=rotations.find(x=>x[0]===200)[1].deviceToken;
    assert.equal((await a.call('/v1/device/self','GET',next))[0],200);
    assert.equal((await b.call('/v1/devices','GET',next))[0],401);
  } finally { await a.close(); await b.close(); }
});

test('invitation and device capacity limits and expired invitation cleanup',()=>{
  let now=1000;const r=createRegistry({now:()=>now});
  try {
    for(let i=0;i<100;i++) assert.equal(r.invite('A').status,201);
    assert.equal(r.invite('Full').status,409);
    now+=600001;
    for(let i=0;i<100;i++) {
      const inv=r.invite('B');assert.equal(inv.status,201);
      assert.equal(r.enroll(inv.body.invitation).status,201);
    }
    assert.equal(r.list().length,100);assert.equal(r.invite('Full').status,409);
    assert.equal(r.revoke(r.list()[0].id),true);assert.equal(r.invite('New').status,201);
  } finally { r.close(); }
});

test('unknown schema fails closed instead of silently resetting state',t=>{
  const file=dir(t);const r=createRegistry({file});r.close();
  const db=new DatabaseSync(file);db.exec('PRAGMA user_version=99');db.close();
  assert.throws(()=>createRegistry({file}),/Unsupported registry schema/);
});

test('rejects a registry readable by other users on POSIX',{skip:process.platform==='win32'},t=>{
  const file=dir(t);const r=createRegistry({file});r.close();chmodSync(file,0o644);
  assert.throws(()=>createRegistry({file}),/must not be readable or writable/);
});

test('rejects shared registry directory and hard-linked state on POSIX',{skip:process.platform==='win32'},async t=>{
  const file=dir(t), {dirname}=await import('node:path');
  const {linkSync,unlinkSync}=await import('node:fs');
  const r=createRegistry({file});r.close();
  chmodSync(dirname(file),0o777);
  try { assert.throws(()=>createRegistry({file}),/parent must be private/); }
  finally { chmodSync(dirname(file),0o700); }
  linkSync(file,file+'.alias');
  try { assert.throws(()=>createRegistry({file}),/one link/); }
  finally { unlinkSync(file+'.alias'); }
});
