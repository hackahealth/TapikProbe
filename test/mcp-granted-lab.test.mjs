import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {once} from 'node:events';
import http from 'node:http';
import {createHub} from '../src/hub.mjs';
import {createGrantedMcpLab} from '../src/mcp-granted-lab.mjs';
import {verifyAudit,AUDIT_LIMIT} from '../src/audit-lab.mjs';

const token=()=>randomBytes(32).toString('base64url');
async function listen(s,t){s.listen(0,'127.0.0.1');await once(s,'listening');t.after(()=>s.close());return s.address().port;}
async function fixture(t,opts={}) {
  const adminToken=token(),hub=createHub({adminToken}),hubPort=await listen(hub,t);
  const request=async(path,method,secret,body)=>{
    const r=await fetch('http://127.0.0.1:'+hubPort+path,{method,headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    return r.json();
  };
  const make=async label=>{const {invitation}=await request('/v1/invitations','POST',adminToken,{label});return request('/v1/enroll','POST',invitation)};
  const a=await make('Selected lab device'),b=await make('Unselected lab device');
  const lab=createGrantedMcpLab({selectedDeviceId:a.device.id,deviceToken:a.deviceToken,hubPort,...opts});
  const port=await listen(lab.server,t);
  return {a,b,adminToken,...lab,request,post:client(port)};
}
function client(port){return async(method,params={},secret=token(),extra={})=>{
  const r=await fetch('http://127.0.0.1:'+port+'/mcp',{method:'POST',headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json',...extra},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
  return [r.status,await r.json()];
};}
const consent=(deviceId,patch={})=>({approved:true,deviceId,modelLabel:'Local model',scopes:['device_status'],ttlMs:1000,...patch});
test('grant-aware MCP scopes, audit, expiry and actual Hub revocation',async t=>{
  let time=1000;
  const f=await fixture(t,{now:()=>time,auditClock:()=>time});
  assert.equal((await f.post('tools/list'))[0],401);
  for(const secret of [f.a.deviceToken,f.b.deviceToken,f.adminToken])assert.equal((await f.post('tools/list',{},secret))[0],401);
  for(const data of [consent(f.b.device.id),consent(f.a.device.id,{approved:false}),consent(f.a.device.id,{scopes:['execute']})])
    await assert.rejects(f.operator.issue(data));
  const x=await f.operator.issue(consent(f.a.device.id));
  const [,list]=await f.post('tools/list',{},x.secret);
  assert.deepEqual(list.result.tools.map(v=>v.name),['device_status']);
  const [,result]=await f.post('tools/call',{name:'device_status'},x.secret);
  assert.deepEqual(JSON.parse(result.result.content[0].text),{device:{...f.a.device,online:null},registration:'enrolled'});
  assert.equal((await f.post('tools/call',{name:'list_devices'},x.secret))[1].error.code,-32602);
  assert.equal((await f.post('tools/call',{name:'device_status',arguments:{id:f.b.device.id}},x.secret))[1].error.code,-32602);
  assert.equal((await f.post('grant/issue',consent(f.a.device.id),x.secret))[1].error.code,-32601);
  assert.equal((await f.post('tools/list',{},x.secret,{'X-Forwarded-For':'127.0.0.1'}))[0],403);
  const y=await f.operator.issue(consent(f.a.device.id,{scopes:['list_devices']}));
  assert.deepEqual(JSON.parse((await f.post('tools/call',{name:'list_devices'},y.secret))[1].result.content[0].text),{devices:[{...f.a.device,online:null}]});
  assert.deepEqual(f.operator.revoke(x.grant.grantId),{revoked:true,audited:true});
  assert.equal((await f.post('tools/list',{},x.secret))[0],401);
  time=2000;assert.equal((await f.post('tools/list',{},y.secret))[0],401);
  const z=await f.operator.issue(consent(f.a.device.id));
  await f.request('/v1/devices/'+f.a.device.id,'DELETE',f.adminToken);
  assert.equal((await f.post('tools/call',{name:'device_status'},z.secret))[1].result.isError,true);
  await assert.rejects(f.operator.issue(consent(f.a.device.id)));
  const records=f.operator.auditSnapshot();
  assert.equal(verifyAudit(records,{checkpoint:f.operator.auditCheckpoint()}).status,'checkpoint-matched');
  assert.ok(records.some(r=>r.event==='identity_read'&&r.outcome==='accepted'));
  assert.ok(records.some(r=>r.event==='identity_read'&&r.outcome==='failed'));
  assert.ok(records.some(r=>r.event==='inventory_read'&&r.outcome==='denied'));
  const all=JSON.stringify({records,list,result});
  for(const secret of [x.secret,y.secret,z.secret,f.adminToken,f.a.deviceToken,f.b.deviceToken,f.b.device.id])assert.ok(!all.includes(secret));
});
test('grant revoked during in-flight read is never returned',async t=>{
  const device={id:randomUUID(),label:'Synthetic lab',enrolledAt:123};
  let release,notify,delayed=false;
  const arrived=new Promise(resolve=>{notify=resolve});
  const hub=http.createServer(async(req,res)=>{
    if(delayed){notify();await new Promise(resolve=>{release=resolve;});}
    res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify({device}));
  });
  const hubPort=await listen(hub,t);
  const lab=createGrantedMcpLab({selectedDeviceId:device.id,deviceToken:token(),hubPort});
  const post=client(await listen(lab.server,t));
  const x=await lab.operator.issue(consent(device.id,{ttlMs:300000}));
  delayed=true;
  const pending=post('tools/call',{name:'device_status'},x.secret);
  await arrived;assert.equal(lab.operator.revokeSelected().revoked,1);release();
  const [,result]=await pending;assert.equal(result.error.code,-32602);assert.ok(!JSON.stringify(result).includes(device.id));
});
test('capacity and audit failure fail closed; revocation still succeeds',async t=>{
  let clock=1234;
  const f=await fixture(t,{auditClock:()=>clock});
  assert.throws(()=>f.server.listen(0,'0.0.0.0'),/127/);
  const grants=[];
  for(let i=0;i<100;i++)grants.push(await f.operator.issue(consent(f.a.device.id,{ttlMs:300000})));
  await assert.rejects(f.operator.issue(consent(f.a.device.id)));
  clock=NaN;
  assert.equal((await f.post('tools/call',{name:'device_status'},grants[0].secret))[0],503);
  assert.deepEqual(f.operator.revoke(grants[0].grant.grantId),{revoked:true,audited:false});
  await assert.rejects(f.operator.issue(consent(f.a.device.id)));
  clock=1234;
  assert.equal((await f.post('tools/list',{},grants[0].secret))[0],401);
  const missing=token();
  while(f.operator.auditSnapshot().length<AUDIT_LIMIT){
    const count=Math.min(32,AUDIT_LIMIT-f.operator.auditSnapshot().length);
    const results=await Promise.all(Array.from({length:count},()=>f.post('tools/list',{},missing)));
    assert.ok(results.every(([status])=>status===401));
  }
  assert.equal((await f.post('tools/call',{name:'device_status'},grants[1].secret))[0],503);
  assert.deepEqual(f.operator.revoke(grants[1].grant.grantId),{revoked:true,audited:false});
  assert.equal(f.operator.auditSnapshot().length,AUDIT_LIMIT);
});
