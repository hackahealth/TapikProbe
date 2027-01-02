import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import https from 'node:https';
import {startTlsLab,certificateFingerprint} from '../src/tls-lab.mjs';

test('actual HTTPS mTLS, known peer identity, deny missing/untrusted/unknown/revoked peers',async t=>{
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
    unknown=leaf('unknown','lab-root'), foreign=leaf('foreign','unrelated-root');
  const fp=certificateFingerprint(known.cert);
  assert.match(fp,/^[0-9a-f]{64}$/);
  const credentials={...server,ca:read('lab-root.crt')};
  await assert.rejects(startTlsLab({}),/Explicit CA/);
  await assert.rejects(startTlsLab({...credentials,port:65536}),/Invalid port/);
  await assert.rejects(startTlsLab({...credentials,peers:[{id:'a',fingerprint:fp},{id:'b',fingerprint:fp}]}),/Duplicate peer/);
  const lab=await startTlsLab({...credentials,peers:[{id:'test-device',fingerprint:fp}]});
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
  assert.deepEqual(await call(known,{agent}),{status:200,body:{status:'ok',peer:{id:'test-device'},mode:'local-mtls-lab'}});
  assert.equal((await call(unknown)).status,403);
  await assert.rejects(call());
  await assert.rejects(call(foreign));
  await assert.rejects(call(known,{ca:read('unrelated-root.crt')}));
  await assert.rejects(call(known,{servername:'wrong-name.test'}));
  assert.equal((await call(known,{servername:'',headers:{Host:'example.test'}})).status,403);
  assert.equal((await call(known,{headers:{Origin:'https://example.test'}})).status,403);
  assert.equal((await call(known,{headers:{Forwarded:'for=192.0.2.1'}})).status,403);
  assert.equal((await call(known,{path:'/v1/commands'})).status,404);
  assert.equal(lab.revokePeer(fp),true);
  assert.equal(lab.revokePeer(fp),false);
  assert.equal((await call(known,{agent})).status,403);
  assert.equal((await call(known,{agent:false})).status,403);
});
