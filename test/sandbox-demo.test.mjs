import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import {runSandboxDemo} from '../src/sandbox-demo.mjs';
const path=fileURLToPath(new URL('../src/sandbox-demo.mjs',import.meta.url));
async function cli(args){
  const child=spawn(process.execPath,[path,...args],{stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='';child.stdout.on('data',v=>stdout+=v);child.stderr.on('data',v=>stderr+=v);
  const timer=setTimeout(()=>child.kill('SIGKILL'),15000);
  try{const [code,signal]=await once(child,'close');return {code,signal,stdout,stderr};}finally{clearTimeout(timer);}
}
test('consent required and invalid arguments refused at command entry',async()=>{
  for(const args of [[],['--consent','http://example.test'],['--wrong']]){
    const r=await cli(args);assert.equal(r.code,2);assert.equal(r.stdout,'');assert.match(r.stderr,/Consent required/);
  }
  await assert.rejects(runSandboxDemo(),/consent/);
});
test('one-command actual foreground demo, safe output and natural process exit',async()=>{
  const r=await cli(['--consent']);
  assert.equal(r.code,0);assert.equal(r.signal,null);
  const result=JSON.parse(r.stdout);
  assert.deepEqual(result,{status:'passed',mode:'synthetic-local-lab',checks:[
    'loopback_memory_hub','synthetic_enrollment','default_deny','grant_scoped_identity_read',
    'out_of_scope_denied','model_grant_revoked','hub_device_revoked','audit_checkpoint_verified','listeners_closed'
  ],persistence:false,remoteAccess:false});
  assert.doesNotMatch(r.stdout+r.stderr,/[A-Za-z0-9_-]{43}/);
});
test('pre-aborted demo refuses to create any service',async()=>{
  const controller=new AbortController();controller.abort();
  await assert.rejects(runSandboxDemo({consent:true,signal:controller.signal}),/cancelled/);
});
test('programmatic foreground demo twice uses fresh ephemeral state and closes',async()=>{
  const first=await runSandboxDemo({consent:true}),second=await runSandboxDemo({consent:true});
  assert.deepEqual(first,second);assert.ok(Object.isFrozen(first)&&Object.isFrozen(first.checks));
});
