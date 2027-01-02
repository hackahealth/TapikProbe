import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createHub } from '../src/hub.mjs';
import { createReadOnlyMcp } from '../src/mcp-readonly.mjs';
const token=()=>randomBytes(32).toString('base64url');

test('local MCP authorization, protocol and actual Hub scoped inventory', async t=>{
  const adminToken=token(), mcpToken=token();
  const hub=createHub({adminToken});
  hub.listen(0,'127.0.0.1');await once(hub,'listening');
  t.after(()=>hub.close());
  const base='http://127.0.0.1:'+hub.address().port;
  const callHub=async(path,method,secret,body)=>{
    const r=await fetch(base+path,{method,headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
    return r.json();
  };
  const makeDevice=async label=>{
    const {invitation}=await callHub('/v1/invitations','POST',adminToken,{label});
    return callHub('/v1/enroll','POST',invitation);
  };
  const a=await makeDevice('Approved Lab A'), b=await makeDevice('Private Lab B');
  const opts={mcpToken,deviceToken:a.deviceToken,hubPort:hub.address().port};
  assert.throws(()=>createReadOnlyMcp({...opts,deviceToken:mcpToken}));
  assert.throws(()=>createReadOnlyMcp({...opts,mcpToken:'short'}));
  const mcp=createReadOnlyMcp(opts);mcp.listen(0,'127.0.0.1');await once(mcp,'listening');
  t.after(()=>mcp.close());
  const endpoint='http://127.0.0.1:'+mcp.address().port+'/mcp';
  const post=async(method,params={},secret=mcpToken,extra={})=>{
    const r=await fetch(endpoint,{method:'POST',headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json',...extra},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
    return [r.status,await r.json()];
  };
  await t.test('reject wrong and upstream credentials, browser origin and bad protocol',async()=>{
    for(const bad of [token(),a.deviceToken,adminToken]) assert.equal((await post('tools/list',{},bad))[0],401);
    assert.equal((await post('tools/list',{},mcpToken,{Origin:'http://evil.example'}))[0],403);
    assert.equal((await post('tools/list',{},mcpToken,{'MCP-Protocol-Version':'1900-01-01'}))[0],400);
  });
  await t.test('initialize advertises only two read-only tools',async()=>{
    const [status,init]=await post('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'lab',version:'1'}});
    assert.equal(status,200);assert.equal(init.result.protocolVersion,'2025-06-18');
    const [,list]=await post('tools/list');
    assert.deepEqual(list.result.tools.map(x=>x.name),['list_devices','device_status']);
    assert.ok(list.result.tools.every(x=>x.annotations.readOnlyHint));
  });
  await t.test('inventory excludes another device, tokens and fabricated online state',async()=>{
    const [,call]=await post('tools/call',{name:'list_devices',arguments:{}});
    assert.deepEqual(JSON.parse(call.result.content[0].text),{devices:[{...a.device,online:null}]});
    assert.ok(!JSON.stringify(call).includes(b.device.id));
    for(const secret of [a.deviceToken,b.deviceToken,adminToken,mcpToken])assert.ok(!JSON.stringify(call).includes(secret));
    const [,status]=await post('tools/call',{name:'device_status'});
    assert.deepEqual(JSON.parse(status.result.content[0].text),{device:{...a.device,online:null},registration:'enrolled'});
  });
  await t.test('no mutable methods or arguments to pivot scope',async()=>{
    for(const p of [{name:'execute',arguments:{}},{name:'list_devices',arguments:{id:b.device.id}}])assert.equal((await post('tools/call',p))[1].error.code,-32602);
    assert.equal((await post('device/delete'))[1].error.code,-32601);
    const get=await fetch(endpoint,{headers:{Authorization:'Bearer '+mcpToken}});
    assert.equal(get.status,405);
    const r=await fetch(endpoint,{method:'POST',headers:{Authorization:'Bearer '+mcpToken,'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',method:'notifications/initialized'})});
    assert.equal(r.status,202);
  });
  await t.test('revocation immediately takes effect',async()=>{
    await callHub('/v1/devices/'+a.device.id,'DELETE',adminToken);
    const [,call]=await post('tools/call',{name:'list_devices'});
    assert.equal(call.result.isError,true);
    assert.ok(!JSON.stringify(call).includes(b.device.id));
  });
});
