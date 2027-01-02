import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const tokenPattern = /^[A-Za-z0-9_-]{43,128}$/;
const digest = value => createHash('sha256').update(value).digest();
const protocols = ['2025-06-18', '2025-03-26'];
const schema = { type: 'object', properties: {}, additionalProperties: false };
const tools = [
  {name:'list_devices', description:'List the single explicitly enrolled device selected by the local operator. Not global inventory or live telemetry.', inputSchema:schema, annotations:{readOnlyHint:true, destructiveHint:false, openWorldHint:false}},
  {name:'device_status', description:'Read the selected device enrollment identity; online status is unknown (no heartbeat in this lab).', inputSchema:schema, annotations:{readOnlyHint:true, destructiveHint:false, openWorldHint:false}}
];
const rpc = (id, result) => ({jsonrpc:'2.0', id, result});
const err = (id, code, message) => ({jsonrpc:'2.0', id, error:{code,message}});
const plain = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const validPort = p => Number.isInteger(p) && p>=1 && p<=65535;
const jsonReply = (res,status,value) => {
  res.writeHead(status, {'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','X-Content-Type-Options':'nosniff'});
  res.end(JSON.stringify(value));
};
async function readBounded(stream, limit) {
  let size=0; const chunks=[];
  for await (const chunk of stream) {
    size += chunk.length;
    if (size>limit) throw new Error('size');
    chunks.push(Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
// Use a direct, per-request Node HTTP socket. Global fetch can honor
// NODE_USE_ENV_PROXY and tunnel the local Hub bearer through a proxy.
// agent:false bypasses the shared/default proxy agent in this lab.
function readHubIdentity(hubPort,deviceToken) {
  return new Promise((resolve,reject)=>{
    let settled=false,timer;
    const finish=(error,value)=>{
      if(settled)return;
      settled=true;clearTimeout(timer);
      if(error)reject(new Error('Hub request failed'));else resolve(value);
    };
    const req=http.request({hostname:'127.0.0.1',port:hubPort,path:'/v1/device/self',
      method:'GET',agent:false,headers:{Authorization:'Bearer '+deviceToken,Accept:'application/json',Connection:'close'}},res=>{
      if(res.statusCode!==200){finish(null,null);res.destroy();return;}
      if(!/^application\/json(?:;|$)/i.test(res.headers['content-type']||'')){
        finish(new Error());res.destroy();return;
      }
      readBounded(res,4096).then(value=>finish(null,value),()=>{finish(new Error());res.destroy();});
    });
    timer=setTimeout(()=>{finish(new Error());req.destroy();},3000);
    req.once('error',()=>finish(new Error()));
    req.end();
  });
}
export async function readSelectedDevice({deviceToken,hubPort,selectedDeviceId}) {
    if(typeof deviceToken!=='string' || !tokenPattern.test(deviceToken) || !validPort(hubPort))throw new Error('Invalid local device configuration');
    // Device credential, never administrative token; no caller-controlled URL or method.
    const result=await readHubIdentity(hubPort,deviceToken);
    if(result===null)return null;
    const d=result?.device;
    if (!plain(d) || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(d.id) ||
        typeof d.label!=='string' || !/^[\p{L}\p{N} _.-]{1,80}$/u.test(d.label) ||
        !Number.isSafeInteger(d.enrolledAt) || d.enrolledAt<0) throw new Error('invalid Hub reply');
    if(selectedDeviceId!==undefined && d.id!==selectedDeviceId) throw new Error('selected device mismatch');
    return {id:d.id,label:d.label,enrolledAt:d.enrolledAt,online:null};
}
export function createReadOnlyMcp({mcpToken, deviceToken, hubPort=8787, selectedDeviceId, grantGate}={}) {
  const gated=grantGate!==undefined;
  if (!tokenPattern.test(deviceToken || '') || !validPort(hubPort) ||
      (!gated && (!tokenPattern.test(mcpToken || '') || mcpToken===deviceToken)) ||
      (gated && (mcpToken!==undefined || typeof grantGate.allowedTools!=='function' || typeof grantGate.allows!=='function' ||
        typeof grantGate.record!=='function' || typeof selectedDeviceId!=='string' ||
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(selectedDeviceId))))
    throw new Error('Distinct random MCP and enrolled device tokens or local grant gate required');
  const hash=gated?null:digest(mcpToken);
  const scope=secret=>{try{return gated?grantGate.allowedTools(secret):tools.map(t=>t.name);}catch{return [];}};
  const allows=(secret,tool)=>{try{return gated?grantGate.allows(secret,tool):tools.some(t=>t.name===tool);}catch{return false;}};
  const audit=(event,outcome)=>{
    if(!gated)return true;
    try{grantGate.record({event,actor:'model',outcome});return true;}catch{return false;}
  };
  const server=http.createServer({requestTimeout:5000,headersTimeout:3000,maxHeaderSize:8192},async (req,res)=>{
    // Reject DNS rebinding and browser-origin requests; endpoint is explicit local model transport only.
    const hosts=req.headersDistinct.host||[];
    if (req.socket.remoteAddress!=='127.0.0.1' || hosts.length!==1 || hosts[0]!=='127.0.0.1:'+req.socket.localPort ||
        ['origin','forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto'].some(name=>req.headersDistinct[name]))
      return jsonReply(res,403,{error:'local_only'});
    if (req.url!=='/mcp') return jsonReply(res,404,{error:'not_found'});
    const auth=req.headersDistinct.authorization||[];
    const got=auth.length===1?/^Bearer ([A-Za-z0-9_-]{43,128})$/.exec(auth[0])?.[1]:undefined;
    const initial=got && got!==deviceToken && (gated?scope(got):timingSafeEqual(hash,digest(got))?scope(got):[]);
    if (!initial || !initial.length) {
      if(!audit('authorization_check','denied'))return jsonReply(res,503,{error:'audit_unavailable'});
      res.setHeader('WWW-Authenticate','Bearer');
      return jsonReply(res,401,{error:'unauthorized'});
    }
    if(!audit('authorization_check','accepted'))return jsonReply(res,503,{error:'audit_unavailable'});
    if(req.method!=='POST') {res.setHeader('Allow','POST');return jsonReply(res,405,{error:'method_not_allowed'});}
    if (!/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')) return jsonReply(res,415,{error:'content_type'});
    const header=req.headers['mcp-protocol-version'];
    if(header!==undefined && !protocols.includes(header)) return jsonReply(res,400,{error:'protocol_version'});
    let m;
    try{m=await readBounded(req,8192);}catch{return jsonReply(res,400,err(null,-32700,'Invalid or oversized JSON'));}
    if(!plain(m) || m.jsonrpc!=='2.0' || typeof m.method!=='string' ||
       ('id' in m && !(typeof m.id==='string' || Number.isSafeInteger(m.id))) ||
       ('params' in m && !plain(m.params))) return jsonReply(res,400,err(null,-32600,'Invalid request'));
    // Body receipt may be delayed; recheck current grant before serving any request.
    const current=scope(got);
    if(!current.length){if(!audit('authorization_check','denied'))return jsonReply(res,503,{error:'audit_unavailable'});return jsonReply(res,401,{error:'unauthorized'});}
    if(!('id' in m)) {res.writeHead(202,{'Cache-Control':'no-store'});return res.end();}
    const p=m.params||{}, id=m.id;
    let out;
    switch(m.method){
      case 'initialize':
        if(typeof p.protocolVersion!=='string' || !plain(p.clientInfo) || !plain(p.capabilities))
          out=err(id,-32602,'Invalid initialize params');
        else out=rpc(id,{protocolVersion:protocols.includes(p.protocolVersion)?p.protocolVersion:protocols[0],capabilities:{tools:{}},serverInfo:{name:'tapikprobe-local-readonly',version:gated?'0.5.0-lab':'0.3.0-lab'},instructions:'Only the selected enrolled device may be read. No execution, network access or live telemetry tools. Null online means unknown, not offline.'});
        break;
      case 'ping': out=rpc(id,{}); break;
      case 'tools/list':
        out=Object.keys(p).length?err(id,-32602,'No pagination'):rpc(id,{tools:tools.filter(t=>current.includes(t.name))}); break;
      case 'tools/call': {
        if(!tools.some(t=>t.name===p.name) ||
           Object.keys(p).some(k=>!['name','arguments'].includes(k)) ||
           (p.arguments!==undefined && (!plain(p.arguments)||Object.keys(p.arguments).length))) {
          if(!audit('authorization_check','denied'))return jsonReply(res,503,{error:'audit_unavailable'});
          out=err(id,-32602,'Unknown tool or invalid arguments'); break;
        }
        const event=p.name==='list_devices'?'inventory_read':'identity_read';
        if(!current.includes(p.name)||!allows(got,p.name)) {
          if(!audit(event,'denied'))return jsonReply(res,503,{error:'audit_unavailable'});
          out=err(id,-32602,'Tool not granted');break;
        }
        try {
          const device=await readSelectedDevice({deviceToken,hubPort,selectedDeviceId});
          if(!device) throw new Error('unavailable');
          // Revocation or expiry while Hub GET was in flight must not disclose a result.
          if(!allows(got,p.name)) {
            if(!audit(event,'denied'))return jsonReply(res,503,{error:'audit_unavailable'});
            out=err(id,-32602,'Tool not granted');break;
          }
          if(!audit(event,'accepted'))return jsonReply(res,503,{error:'audit_unavailable'});
          const payload=p.name==='list_devices'?{devices:[device]}:{device,registration:'enrolled'};
          out=rpc(id,{content:[{type:'text',text:JSON.stringify(payload)}]});
        } catch {if(!audit(event,'failed'))return jsonReply(res,503,{error:'audit_unavailable'});out=rpc(id,{isError:true,content:[{type:'text',text:'Device enrollment unavailable or revoked; verify local Hub and credential. No status inferred.'}]});}
        break;
      }
      default: if(!audit('authorization_check','denied'))return jsonReply(res,503,{error:'audit_unavailable'});out=err(id,-32601,'Method not found');
    }
    return jsonReply(res,200,out);
  });
  const listen=server.listen.bind(server);
  server.listen=(port,host,callback)=>{
    if(!Number.isInteger(port)||port<0||port>65535||host!=='127.0.0.1'||(callback!==undefined&&typeof callback!=='function'))
      throw new Error('Explicit 127.0.0.1 TCP bind required');
    return listen(port,host,callback);
  };
  return server;
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  const port=Number(process.env.TAPIKPROBE_MCP_PORT||8788), hubPort=Number(process.env.TAPIKPROBE_PORT||8787);
  if(!validPort(port))throw new Error('Invalid MCP port');
  const server=createReadOnlyMcp({mcpToken:process.env.TAPIKPROBE_MCP_TOKEN,deviceToken:process.env.TAPIKPROBE_DEVICE_TOKEN,hubPort});
  server.listen(port,'127.0.0.1',()=>console.log('TapikProbe local read-only MCP listening on 127.0.0.1:'+port+'/mcp'));
}