import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createHub } from '../src/hub.mjs';

test('rejects missing or short administrative secret', () => {
  assert.throws(()=>createHub());
  assert.throws(()=>createHub({adminToken:'short'}));
});
test('HTTP enrollment and authorization lifecycle', async t => {
  const adminToken=randomBytes(32).toString('base64url');
  let now=1000;
  const server=createHub({adminToken,now:()=>now});
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(()=>server.close());
  const base='http://127.0.0.1:'+server.address().port;
  const call=async (path,method='GET',token,body)=>{
    const headers={};
    if(token) headers.Authorization='Bearer '+token;
    if(body!==undefined) headers['Content-Type']='application/json';
    const response=await fetch(base+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
    assert.equal(response.headers.get('cache-control'),'no-store');
    return [response.status,await response.json()];
  };
  await t.test('public health is limited and inventory requires authentication',async()=>{
    assert.deepEqual(await call('/health'),[200,{status:'ok',mode:'local-lab'}]);
    assert.equal((await call('/v1/devices'))[0],401);
    assert.equal((await call('/v1/invitations','POST',undefined,{label:'A'}))[0],401);
  });
  let enrolled;
  await t.test('one-time invitation, strict label and replay protection',async()=>{
    assert.equal((await call('/v1/invitations','POST',adminToken,{label:'<script>'}))[0],400);
    assert.equal((await call('/v1/invitations','POST',adminToken,{label:'A',extra:true}))[0],400);
    const [status,{invitation}]=await call('/v1/invitations','POST',adminToken,{label:'Lab A'});
    assert.equal(status,201);
    const [es,result]=await call('/v1/enroll','POST',invitation);
    assert.equal(es,201); enrolled=result;
    assert.equal((await call('/v1/enroll','POST',invitation))[0],401);
  });
  await t.test('device scope and inventory redaction',async()=>{
    assert.deepEqual(await call('/v1/device/self','GET',enrolled.deviceToken),[200,{device:enrolled.device}]);
    assert.equal((await call('/v1/devices','GET',enrolled.deviceToken))[0],401);
    assert.equal((await call('/v1/device/self','GET',adminToken))[0],401);
    assert.deepEqual(await call('/v1/devices','GET',adminToken),[200,{devices:[enrolled.device]}]);
    assert.equal((await call('/v1/commands','POST',adminToken,{}))[0],404);
  });
  await t.test('expiry and revocation',async()=>{
    const [,{invitation}]=await call('/v1/invitations','POST',adminToken,{label:'Lab B'});
    now+=600001;
    assert.equal((await call('/v1/enroll','POST',invitation))[0],401);
    assert.equal((await call('/v1/devices/'+enrolled.device.id,'DELETE',enrolled.deviceToken))[0],401);
    assert.deepEqual(await call('/v1/devices/'+enrolled.device.id,'DELETE',adminToken),[200,{revoked:true}]);
    assert.equal((await call('/v1/device/self','GET',enrolled.deviceToken))[0],401);
  });
});

test('local-only bind and authority deny proxy, origin and ambiguous credentials', async t=>{
  const adminToken=randomBytes(32).toString('base64url');
  const server=createHub({adminToken});
  assert.throws(()=>server.listen(0),/explicit/);
  assert.throws(()=>server.listen(0,'0.0.0.0'),/explicit/);
  assert.throws(()=>server.listen({port:0,host:'127.0.0.1'}),/explicit/);
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  const {request}=await import('node:http');
  const port=server.address().port;
  const call=(headers,path='/health')=>new Promise((resolve,reject)=>{
    const req=request({hostname:'127.0.0.1',port,path,headers},res=>{
      res.resume(); res.on('end',()=>resolve(res.statusCode));
    });
    req.on('error',reject); req.end();
  });
  assert.equal(await call({Host:'127.0.0.1:'+port}),200);
  assert.equal(await call({Host:'example.test:'+port}),403);
  assert.equal(await call({Host:'127.0.0.1:'+port,Origin:'https://example.test'}),403);
  assert.equal(await call({Host:'127.0.0.1:'+port,Forwarded:'for=192.0.2.1'}),403);
  assert.equal(await call({Host:'127.0.0.1:'+port,'X-Forwarded-Host':'example.test'}),403);
  assert.equal(await call({Host:'127.0.0.1:'+port,Authorization:'Bearer '+adminToken},'/v1/devices'),200);
  assert.equal(await call(['Host','127.0.0.1:'+port,'Authorization','Bearer '+adminToken,'Authorization','Bearer '+adminToken],'/v1/devices'),401);
});
