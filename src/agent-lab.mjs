import http from 'node:http';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';

const TOKEN = /^[A-Za-z0-9_-]{32,128}$/;
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function parsePort(base) {
  const match = /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(base);
  if (!match || Number(match[1]) > 65535) throw new Error('loopback_url_required');
  return Number(match[1]);
}
const validToken = value => typeof value === 'string' && TOKEN.test(value);
function checkedDevice(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      typeof value.id !== 'string' || !ID.test(value.id) ||
      typeof value.label !== 'string' || !/^[\p{L}\p{N} _.-]{1,80}$/u.test(value.label) ||
      !Number.isSafeInteger(value.enrolledAt) || value.enrolledAt < 0)
    throw new Error('invalid_hub_response');
  return {id:value.id,label:value.label,enrolledAt:value.enrolledAt};
}
function request(port, path, method, token, expectedStatus) {
  return new Promise((resolve,reject)=>{
    const req=http.request({hostname:'127.0.0.1',port,path,method,agent:false,
      headers:{Authorization:'Bearer '+token,'Accept':'application/json','Connection':'close'}},res=>{
      if (res.statusCode!==expectedStatus) {
        res.destroy(); return reject(new Error('hub_request_rejected'));
      }
      if (!/^application\/json(?:;|$)/i.test(res.headers['content-type']||'')) {
        res.destroy(); return reject(new Error('invalid_hub_response'));
      }
      let size=0; const chunks=[];
      res.on('data',chunk=>{
        size+=chunk.length;
        if(size>4096){res.destroy();reject(new Error('invalid_hub_response'));return;}
        chunks.push(chunk);
      });
      res.on('error',()=>reject(new Error('hub_request_failed')));
      res.on('aborted',()=>reject(new Error('hub_request_failed')));
      res.on('end',()=>{
        try { const result=JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if(!result || typeof result!=='object' || Array.isArray(result)) throw new Error();
          resolve(result);
        } catch {reject(new Error('invalid_hub_response'));}
      });
    });
    const timer=setTimeout(()=>req.destroy(new Error('deadline')),5000);
    req.once('close',()=>clearTimeout(timer));
    req.once('error',()=>reject(new Error('hub_request_failed')));
    req.end();
  });
}
/** Explicit in-memory lab session. No background work, disk writes or OS access. */
export async function enrollLabAgent({base,invitation,consent=false}={}) {
  if(consent!==true) throw new Error('explicit_consent_required');
  const port=parsePort(base);
  if(!validToken(invitation)) throw new Error('invalid_invitation');
  const result=await request(port,'/v1/enroll','POST',invitation,201);
  invitation=undefined;
  const device=checkedDevice(result.device);
  if(!validToken(result.deviceToken)) throw new Error('invalid_hub_response');
  let token=result.deviceToken;
  delete result.deviceToken;
  let busy=false;
  async function operation(rotate) {
    if(!token) throw new Error('session_closed');
    if(busy) throw new Error('session_busy');
    busy=true;
    try {
      const result=await request(port,rotate?'/v1/device/self/rotate':'/v1/device/self',
        rotate?'POST':'GET',token,200);
      const current=checkedDevice(result.device);
      if(!token || current.id!==device.id || current.label!==device.label ||
        current.enrolledAt!==device.enrolledAt) throw new Error('invalid_hub_response');
      if(rotate){
        if(!validToken(result.deviceToken)||result.deviceToken===token) throw new Error('invalid_hub_response');
        token=result.deviceToken;delete result.deviceToken;
      }
      return current;
    } catch (error) {
      // Unknown outcome after a rotation cannot be retried safely. End the session.
      token=undefined;throw error;
    } finally {busy=false;}
  }
  return Object.freeze({device:Object.freeze(device),self:()=>operation(false),
    rotate:()=>operation(true),close:()=>{token=undefined;}});
}

export async function cli() {
  const args=process.argv.slice(2);
  if(args.length!==2 || args[0]!=='--consent' || process.stdin.isTTY)
    throw new Error('usage: node src/agent-lab.mjs --consent http://127.0.0.1:PORT (private stdin required)');
  const base=args[1]; parsePort(base);
  const input=createInterface({input:process.stdin,crlfDelay:Infinity});
  let session;
  try {
    for await(const line of input) {
      if(!session){
        session=await enrollLabAgent({base,invitation:line,consent:true});
        console.log(JSON.stringify({event:'enrolled',device:session.device}));
      } else if(line==='self' || line==='rotate'){
        console.log(JSON.stringify({event:line,device:await session[line]()}));
      } else if(line==='quit') break;
      else throw new Error('invalid_command');
    }
    if(!session) throw new Error('missing_invitation');
  } finally {session?.close();input.close();process.stdin.destroy();}
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)
  cli().catch(()=>{console.error('Lab agent ended; check consent, input, and Hub status. No secrets printed; do not retry an uncertain enrollment or rotation.');process.exitCode=1;});
