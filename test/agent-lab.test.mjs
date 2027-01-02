import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import { createHub } from '../src/hub.mjs';
import { enrollLabAgent } from '../src/agent-lab.mjs';

const adminToken=randomBytes(32).toString('base64url');

async function fixture(t) {
  const hub=createHub({adminToken});
  hub.listen(0,'127.0.0.1');await once(hub,'listening');
  t.after(()=>hub.close());
  const base='http://127.0.0.1:'+hub.address().port;
  const call=async(path,method='GET',body)=>{
    const res=await fetch(base+path,{method,headers:{Authorization:'Bearer '+adminToken,'Content-Type':'application/json'},
      body:body===undefined?undefined:JSON.stringify(body)});
    return [res.status,await res.json()];
  };
  const invite=async(label='Lab Agent')=>{
    const [status,result]=await call('/v1/invitations','POST',{label});
    assert.equal(status,201);return result.invitation;
  };
  return {base,invite,call};
}

test('requires explicit consent and exact literal loopback URL',async()=>{
  for(const base of ['http://localhost:8787','https://127.0.0.1:8787','http://127.0.0.1:8787/','http://127.0.0.2:8787',
    'http://127.0.0.1:65536','http://example.test:8787','http://127.0.0.1:08787','http://user@127.0.0.1:8787'])
    await assert.rejects(enrollLabAgent({base,invitation:adminToken,consent:true}),/loopback_url_required/);
  await assert.rejects(enrollLabAgent({base:'http://127.0.0.1:1',invitation:adminToken}),/explicit_consent_required/);
  await assert.rejects(enrollLabAgent({base:'http://127.0.0.1:1',invitation:'bad',consent:true}),/invalid_invitation/);
});

test('enrollment, self, rotation, concurrent guard, revoked session and replay',async t=>{
  const {base,invite,call}=await fixture(t);
  const invitation=await invite();
  const agent=await enrollLabAgent({base,invitation,consent:true});
  assert.equal(agent.device.label,'Lab Agent');
  assert.equal(Object.keys(agent).includes('token'),false);
  assert.deepEqual(await agent.self(),agent.device);
  const rotating=agent.rotate();
  await assert.rejects(agent.self(),/session_busy/);
  assert.deepEqual(await rotating,agent.device);
  assert.deepEqual(await agent.self(),agent.device);
  await assert.rejects(enrollLabAgent({base,invitation,consent:true}),/hub_request_rejected/);
  assert.deepEqual(await call('/v1/devices'),[200,{devices:[agent.device]}]);
  assert.equal((await call('/v1/devices/'+agent.device.id,'DELETE'))[0],200);
  await assert.rejects(agent.self(),/hub_request_rejected/);
  await assert.rejects(agent.self(),/session_closed/);
});

test('redirect never followed, errors do not disclose token',async t=>{
  let count=0;
  const h=http.createServer((req,res)=>{count++;res.writeHead(302,{Location:'/other'});res.end();});
  h.listen(0,'127.0.0.1');await once(h,'listening');t.after(()=>h.close());
  await assert.rejects(enrollLabAgent({base:'http://127.0.0.1:'+h.address().port,invitation:adminToken,consent:true}),
    e=>e.message==='hub_request_rejected'&&!e.message.includes(adminToken));
  assert.equal(count,1);
});

test('foreground CLI reads private stdin only, emits identity, rotates and quits',async t=>{
  const {base,invite,call}=await fixture(t);
  const invitation=await invite('CLI Agent');
  const child=spawn(process.execPath,['src/agent-lab.mjs','--consent',base],{stdio:['pipe','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',c=>stdout+=c);child.stderr.on('data',c=>stderr+=c);
  child.stdin.end(invitation+'\nself\nrotate\nquit\n');
  const [code]=await once(child,'close');assert.equal(code,0,stderr);
  const records=stdout.trim().split('\n').map(JSON.parse);
  assert.deepEqual(records.map(x=>x.event),['enrolled','self','rotate']);
  assert.ok(records.every(x=>x.device.id===records[0].device.id));
  assert.equal(stdout.includes(invitation),false);assert.equal(stderr.includes(invitation),false);
  assert.deepEqual(await call('/v1/devices'),[200,{devices:[records[0].device]}]);
});
