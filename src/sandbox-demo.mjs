import {createHub} from './hub.mjs';
import {createGrantedMcpLab} from './mcp-granted-lab.mjs';
import {verifyAudit} from './audit-lab.mjs';
import {randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const randomSecret=()=>randomBytes(32).toString('base64url');
const requireTrue=value=>{if(!value)throw new Error('demo_check_failed');};
const ensureStatus=(result,expected)=>{requireTrue(result.status===expected);return result.body;};
async function listen(server){
  await new Promise((resolve,reject)=>{
    server.once('error',reject);server.listen(0,'127.0.0.1',()=>{server.removeListener('error',reject);resolve();});
  });
  const a=server.address();requireTrue(a?.address==='127.0.0.1'&&Number.isInteger(a.port));return a.port;
}
async function close(server) {
  if(!server)return;
  // Close listener before actively draining only the demo's own connections.
  await new Promise((resolve,reject)=>{server.close(error=>{if(error&&error.code!=='ERR_SERVER_NOT_RUNNING')reject(new Error('demo_close_failed'));else resolve();});server.closeAllConnections();});
  requireTrue(!server.listening);
}
async function localRequest(port,path,{method='GET',secret,body,signal}={}){
  const headers={'Accept':'application/json','Content-Type':'application/json'};
  if(secret!==undefined)headers.Authorization='Bearer '+secret;
  const r=await fetch('http://127.0.0.1:'+port+path,{method,headers,
    body:body===undefined?undefined:JSON.stringify(body),redirect:'error',
    signal:signal?AbortSignal.any([signal,AbortSignal.timeout(3000)]):AbortSignal.timeout(3000)});
  let bytes=0;const chunks=[];
  for await(const chunk of r.body){bytes+=chunk.length;if(bytes>8192)throw new Error('demo_response_invalid');chunks.push(Buffer.from(chunk));}
  return {status:r.status,body:JSON.parse(Buffer.concat(chunks).toString('utf8'))};
}
/** A single-use foreground synthetic demonstration; no environment configuration,
 * credentials, host inventory or persistent state is loaded or emitted. */
export async function runSandboxDemo({consent=false,signal}={}){
  if(consent!==true)throw new Error('explicit_demo_consent_required');
  if(signal?.aborted)throw new Error('demo_cancelled');
  let hub,lab;
  const checks=[];
  try {
    const adminToken=randomSecret();
    hub=createHub({adminToken,registryFile:':memory:'});
    const hubPort=await listen(hub);checks.push('loopback_memory_hub');
    const callHub=(path,method,secret,body)=>localRequest(hubPort,path,{method,secret,body,signal});
    const enroll=async label=>{
      const invite=ensureStatus(await callHub('/v1/invitations','POST',adminToken,{label}),201);
      const response=ensureStatus(await callHub('/v1/enroll','POST',invite.invitation),201);
      return response;
    };
    const selected=await enroll('Synthetic demo device');
    const other=await enroll('Synthetic excluded device');
    checks.push('synthetic_enrollment');
    lab=createGrantedMcpLab({selectedDeviceId:selected.device.id,deviceToken:selected.deviceToken,hubPort});
    const mcpPort=await listen(lab.server);
    const mcp=(method,params,secret)=>localRequest(mcpPort,'/mcp',{method:'POST',secret,signal,
      body:{jsonrpc:'2.0',id:1,method,params}});
    ensureStatus(await mcp('tools/list',{}),401);checks.push('default_deny');
    const consentInput={approved:true,deviceId:selected.device.id,modelLabel:'Synthetic local client',
      scopes:['device_status'],ttlMs:300000};
    const grant=await lab.operator.issue(consentInput);
    const init=ensureStatus(await mcp('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'demo',version:'1'}},grant.secret),200);
    requireTrue(init.result?.protocolVersion==='2025-06-18');
    const list=ensureStatus(await mcp('tools/list',{},grant.secret),200);
    requireTrue(list.result?.tools?.length===1&&list.result.tools[0].name==='device_status');
    const response=ensureStatus(await mcp('tools/call',{name:'device_status',arguments:{}},grant.secret),200);
    const result=JSON.parse(response.result.content[0].text);
    requireTrue(result.device.id===selected.device.id&&result.device.online===null&&result.registration==='enrolled'&&
      !JSON.stringify(response).includes(other.device.id));
    checks.push('grant_scoped_identity_read');
    const denied=ensureStatus(await mcp('tools/call',{name:'list_devices'},grant.secret),200);
    requireTrue(denied.error?.code===-32602);
    const mutation=ensureStatus(await mcp('tools/call',{name:'execute'},grant.secret),200);
    requireTrue(mutation.error?.code===-32602);checks.push('out_of_scope_denied');
    requireTrue(lab.operator.revoke(grant.grant.grantId).revoked);
    ensureStatus(await mcp('tools/list',{},grant.secret),401);checks.push('model_grant_revoked');
    const replacement=await lab.operator.issue(consentInput);
    requireTrue(ensureStatus(await callHub('/v1/devices/'+selected.device.id,'DELETE',adminToken),200).revoked);
    const revoked=ensureStatus(await mcp('tools/call',{name:'device_status'},replacement.secret),200);
    requireTrue(revoked.result?.isError===true);checks.push('hub_device_revoked');
    const records=lab.operator.auditSnapshot();
    requireTrue(verifyAudit(records,{checkpoint:lab.operator.auditCheckpoint()}).status==='checkpoint-matched');
    const auditText=JSON.stringify(records);
    for(const secret of [adminToken,selected.deviceToken,other.deviceToken,grant.secret,replacement.secret])
      requireTrue(!auditText.includes(secret));
    checks.push('audit_checkpoint_verified');
  } finally {
    try{await close(lab?.server);}finally{await close(hub);}
  }
  checks.push('listeners_closed');
  return Object.freeze({status:'passed',mode:'synthetic-local-lab',checks:Object.freeze(checks),persistence:false,remoteAccess:false});
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  if(process.argv.length!==3||process.argv[2]!=='--consent'){
    console.error('Consent required: node src/sandbox-demo.mjs --consent (synthetic identities, disposable credentials, loopback only; exits automatically).');
    process.exitCode=2;
  } else {
    const controller=new AbortController();
    const interrupt=()=>controller.abort();
    process.once('SIGINT',interrupt);process.once('SIGTERM',interrupt);
    try{console.log(JSON.stringify(await runSandboxDemo({consent:true,signal:controller.signal})));}
    catch{console.error('Synthetic local demo stopped or failed; no credentials printed.');process.exitCode=1;}
    finally{process.removeListener('SIGINT',interrupt);process.removeListener('SIGTERM',interrupt);}
  }
}
