import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import https from 'node:https';
import {certificateFingerprint,startTlsLab} from '../src/tls-lab.mjs';
import {startTlsRegistryLab} from '../src/tls-registry-lab.mjs';
import {createRegistry} from '../src/registry.mjs';

test('mTLS registry bridge isolates mapped devices and revalidates current enrollment',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'tapikprobe-mtls-test-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  // Disposable local certificates only. No external CA or network access.
  const openssl=args=>execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});
  const read=p=>readFileSync(join(dir,p));
  const ca=(name)=>{
    openssl(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+name,
      '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',name+'.key','-out',name+'.crt']);
  };
  const leaf=(name,issuer,server=false)=>{
    openssl(['req','-newkey','rsa:2048','-nodes','-subj','/CN='+name,'-keyout',name+'.key','-out',name+'.csr']);
    writeFileSync(join(dir,name+'.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='+
      (server?'serverAuth\nsubjectAltName=IP:127.0.0.1\n':'clientAuth\n'));
    openssl(['x509','-req','-in',name+'.csr','-CA',issuer+'.crt','-CAkey',issuer+'.key','-CAcreateserial','-days','1',
      '-extfile',name+'.ext','-out',name+'.crt']);
    return {cert:read(name+'.crt'),key:read(name+'.key')};
  };
  ca('lab-root');ca('unrelated-root');
  const server=leaf('lab-server','lab-root',true), known=leaf('known','lab-root'),
    unknown=leaf('unknown','lab-root'), foreign=leaf('foreign','unrelated-root'), other=leaf('other','lab-root');

  const registry=createRegistry();
  let registryOpen=true;
  t.after(()=>{if(registryOpen) registry.close();});
  const first=registry.enroll(registry.invite('First').body.invitation).body;
  const second=registry.enroll(registry.invite('Second').body.invitation).body;
  const credentials={...server,ca:read('lab-root.crt')};
  const bindings=[
    {deviceId:first.device.id,fingerprint:certificateFingerprint(known.cert)},
    {deviceId:second.device.id,fingerprint:certificateFingerprint(other.cert)}
  ];
  await assert.rejects(startTlsRegistryLab({...credentials,bindings}),/registry required/);
  await assert.rejects(startTlsRegistryLab({...credentials,registry,bindings:[]}),/bindings required/);
  await assert.rejects(startTlsRegistryLab({...credentials,registry,bindings:[{...bindings[0],deviceId:'99999999-9999-4999-8999-999999999999'}]}),/current enrolled device/);
  await assert.rejects(startTlsRegistryLab({...credentials,registry,bindings:[bindings[0],{...bindings[1],fingerprint:bindings[0].fingerprint}]}),/Duplicate peer/);
  const lab=await startTlsRegistryLab({...credentials,registry,bindings});
  t.after(()=>lab.close());
  const agent=new https.Agent({keepAlive:true,maxSockets:1});
  t.after(()=>agent.destroy());
  const call=(certs={},overrides={})=>new Promise((resolve,reject)=>{
    const req=https.request({hostname:'127.0.0.1',port:lab.port,path:'/v1/identity',
      method:'GET',ca:credentials.ca,rejectUnauthorized:true,...certs,...overrides},res=>{
      const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(Buffer.concat(chunks))}));
    });
    req.setTimeout(3000,()=>req.destroy(new Error('timeout')));
    req.on('error',reject);req.end();
  });
  const result=id=>({status:200,body:{status:'ok',peer:{id},mode:'local-mtls-lab'}});
  const firstResult=await call(known,{agent});
  assert.deepEqual(firstResult,result(first.device.id));
  assert.deepEqual(await call(other,{agent:false}),result(second.device.id));
  for (const secret of [first.deviceToken,second.deviceToken,bindings[0].fingerprint,bindings[1].fingerprint,second.device.id,'First','Second'])
    assert.equal(JSON.stringify(firstResult).includes(secret),false);
  assert.equal((await call(known,{agent:false,path:'/v1/identity?deviceId='+second.device.id})).status,404);
  assert.equal((await call(known,{agent:false,path:'/v1/devices/'+second.device.id})).status,404);
  assert.equal((await call(known,{agent:false,path:'/v1/devices'})).status,404);
  assert.equal((await call(known,{agent:false,method:'DELETE'})).status,404);
  assert.equal((await call(unknown,{agent:false})).status,403);
  await assert.rejects(call(foreign,{agent:false}));
  await assert.rejects(call({}, {agent:false}));
  // A certificate binding is independent of the legacy bearer credential;
  // rotation keeps the enrolled UUID unchanged, but revocation removes it.
  const rotated=registry.rotate(first.deviceToken);
  assert.equal(rotated.status,200);
  assert.deepEqual(await call(known,{agent}),result(first.device.id));
  assert.equal(registry.revoke(first.device.id),true);
  assert.deepEqual(await call(known,{agent}),{status:403,body:{error:'unauthorized_peer'}});
  assert.deepEqual(await call(known,{agent:false}),{status:403,body:{error:'unauthorized_peer'}});
  assert.deepEqual(await call(other,{agent:false}),result(second.device.id));
  // Registry failure must deny further identity calls without exposing details.
  registry.close();registryOpen=false;
  assert.deepEqual(await call(other,{agent:false}),{status:403,body:{error:'unauthorized_peer'}});
  for (const guard of [()=>{throw new Error('test failure');},()=>1,async()=>{throw new Error('test async failure');}]) {
    const guarded=await startTlsLab({...credentials,peers:[{id:'guarded',fingerprint:bindings[0].fingerprint}],peerEnrollmentCheck:guard});
    try { assert.deepEqual(await call(known,{agent:false,port:guarded.port}),{status:403,body:{error:'unauthorized_peer'}}); }
    finally { await guarded.close(); }
  }
});
