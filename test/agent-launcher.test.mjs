import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {randomBytes} from 'node:crypto';
import {createHub} from '../src/hub.mjs';
import {checkRequirements,preflight} from '../src/agent-launcher.mjs';

function run(args,input=''){
  return new Promise((resolve,reject)=>{
    const child=spawn(process.execPath,['src/agent-launcher.mjs',...args],{stdio:['pipe','pipe','pipe']});
    let stdout='',stderr='';
    child.stdout.on('data',v=>stdout+=v);child.stderr.on('data',v=>stderr+=v);
    child.once('error',reject);child.stdin.on('error',reject);child.once('close',code=>resolve({stdout,stderr,code}));
    child.stdin.end(input);
  });
}
test('minimum stable Node 22.13 and exact loopback',()=>{
  assert.throws(()=>checkRequirements('22.12.0','http://127.0.0.1:8787'));
  assert.throws(()=>checkRequirements('22.13.0-beta','http://127.0.0.1:8787'));
  assert.doesNotThrow(()=>checkRequirements('22.13.0','http://127.0.0.1:65535'));
  for(const endpoint of ['http://localhost:8787','http://127.0.0.1:65536','http://127.0.0.1:8787/','http://example.test:8787'])
    assert.throws(()=>checkRequirements('24.24.0',endpoint));
});
test('preflight performs actual in-memory SQLite test and no network request',async()=>{
  assert.equal((await preflight('http://127.0.0.1:1')).sqlite,true);
  const r=await run(['--check','http://127.0.0.1:1']);
  assert.equal(r.code,0);assert.equal(JSON.parse(r.stdout).sqlite,true);
});
test('launcher requires explicit consent and rejects an unapproved endpoint',async()=>{
  for(const args of [[],['http://127.0.0.1:8787'],['--consent','http://example.test:8787']]){
    const r=await run(args);assert.equal(r.code,1);assert.equal(r.stdout,'');
  }
});
test('actual foreground launcher runs Agent with synthetic invitation via private stdin',async t=>{
  const adminToken=randomBytes(32).toString('base64url');
  const hub=createHub({adminToken});
  hub.listen(0,'127.0.0.1');await once(hub,'listening');t.after(()=>hub.close());
  const base='http://127.0.0.1:'+hub.address().port;
  const res=await fetch(base+'/v1/invitations',{method:'POST',headers:{Authorization:'Bearer '+adminToken,'Content-Type':'application/json'},body:JSON.stringify({label:'Launcher Lab'})});
  assert.equal(res.status,201);const {invitation}=await res.json();
  const r=await run(['--consent',base],invitation+'\nself\nrotate\nquit\n');
  assert.equal(r.code,0,r.stderr);
  assert.match(r.stderr,/Foreground local lab/);
  const events=r.stdout.trim().split('\n').map(JSON.parse);
  assert.deepEqual(events.map(x=>x.event),['enrolled','self','rotate']);
  assert.ok(events.every(x=>x.device.id===events[0].device.id));
  assert.equal((r.stdout+r.stderr).includes(invitation),false);
});
