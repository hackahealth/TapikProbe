import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import http from 'node:http';
import {createHub} from '../src/hub.mjs';
import {enrollLabAgent} from '../src/agent-lab.mjs';
import {inspectAgentHealth} from '../src/agent-health.mjs';
function launch(base){
  return new Promise((resolve,reject)=>{
    const child=spawn(process.execPath,['src/agent-health.mjs','--check',base],{stdio:['ignore','pipe','pipe']});
    let stdout='',stderr='';child.stdout.on('data',c=>stdout+=c);child.stderr.on('data',c=>stderr+=c);
    child.once('error',reject);child.once('close',code=>resolve({stdout,stderr,code}));
  });
}
async function fixture(t){
  const adminToken=randomBytes(32).toString('base64url'),hub=createHub({adminToken});
  hub.listen(0,'127.0.0.1');await once(hub,'listening');t.after(()=>hub.close());
  const base='http://127.0.0.1:'+hub.address().port;
  const call=async(path,method='GET',body)=>{
    const res=await fetch(base+path,{method,headers:{Authorization:'Bearer '+adminToken,'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    return {status:res.status,body:await res.json()};
  };
  return {base,call};
}
test('health CLI actual subprocess verifies runtime and Hub, does not enroll',async t=>{
  const {base,call}=await fixture(t);
  const r=await launch(base);assert.equal(r.code,0,r.stderr);
  const s=JSON.parse(r.stdout);
  assert.equal(s.hub,'reachable');assert.equal(s.enrollment,'not_checked');
  assert.equal(s.runtime.sqlite,'ok');
  assert.deepEqual(Object.keys(s.process).sort(),['memoryMiB','uptimeSeconds']);
  assert.ok(Number.isInteger(s.process.uptimeSeconds));assert.ok(s.process.memoryMiB>0);
  assert.deepEqual((await call('/v1/devices')).body,{devices:[]});
});
test('existing session self status verified, revoked status not verified, no identity in result',async t=>{
  const {base,call}=await fixture(t);
  const {body:{invitation}}=await call('/v1/invitations','POST',{label:'Sensitive Lab Label'});
  const session=await enrollLabAgent({base,invitation,consent:true});
  t.after(()=>session.close());
  const health=await inspectAgentHealth({base,session});
  assert.equal(health.enrollment,'verified_existing_session');
  assert.equal(JSON.stringify(health).includes(session.device.id),false);
  assert.equal(JSON.stringify(health).includes(session.device.label),false);
  assert.equal((await call('/v1/devices')).body.devices.length,1);
  await call('/v1/devices/'+session.device.id,'DELETE');
  assert.equal((await inspectAgentHealth({base,session})).enrollment,'not_verified');
});
test('rejects nonliteral or nonloopback destination before request',async()=>{
  for(const base of ['http://localhost:8787','http://example.test:8787','http://127.0.0.2:8787','http://127.0.0.1:8787/'])
    await assert.rejects(inspectAgentHealth({base}));
  const r=await launch('http://example.test:8787');assert.equal(r.code,1);assert.equal(r.stdout,'');
});
test('closed port returns unavailable without fake enrollment or secret disclosure',async t=>{
  const h=http.createServer();h.listen(0,'127.0.0.1');await once(h,'listening');
  const base='http://127.0.0.1:'+h.address().port;await new Promise(r=>h.close(r));
  const result=await launch(base);assert.equal(result.code,2);
  assert.equal(JSON.parse(result.stdout).hub,'unavailable');
  assert.equal(JSON.parse(result.stdout).enrollment,'not_checked');
});
test('redirect and unexpected payload not followed or printed',async t=>{
  const marker=randomBytes(32).toString('base64url');let requests=0;
  let redirect=true;
  const h=http.createServer((req,res)=>{
    requests++;
    if(redirect){res.writeHead(302,{Location:'/other'});res.end();return;}
    res.writeHead(200,{'Content-Type':'application/json'});
    res.end(JSON.stringify({status:'ok',mode:'local-lab',extra:marker}));
  });h.listen(0,'127.0.0.1');await once(h,'listening');t.after(()=>h.close());
  const base='http://127.0.0.1:'+h.address().port;
  assert.equal((await inspectAgentHealth({base})).hub,'unexpected_response');
  assert.equal(requests,1);redirect=false;
  const r=await launch(base);assert.equal(r.code,2);assert.equal(JSON.parse(r.stdout).hub,'unexpected_response');
  assert.equal((r.stdout+r.stderr).includes(marker),false);assert.equal(requests,2);
});
