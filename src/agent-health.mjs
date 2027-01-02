import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { checkRequirements, preflight } from './agent-launcher.mjs';

function hubHealth(base){
  const port=Number(base.slice(base.lastIndexOf(':')+1));
  return new Promise(resolve=>{
    let done=false;
    const finish=status=>{if(!done){done=true;clearTimeout(timer);resolve(status);}};
    const req=http.request({hostname:'127.0.0.1',port,path:'/health',method:'GET',agent:false,
      headers:{Accept:'application/json',Connection:'close'}},res=>{
      if(res.statusCode!==200 || !/^application\/json(?:;|$)/i.test(res.headers['content-type']||'')){
        finish('unexpected_response');res.destroy();return;
      }
      let size=0;const chunks=[];
      res.on('data',chunk=>{
        size+=chunk.length;
        if(size>1024){finish('unexpected_response');res.destroy();return;}
        chunks.push(chunk);
      });
      res.on('error',()=>finish('unavailable'));
      res.on('aborted',()=>finish('unavailable'));
      res.on('end',()=>{
        try {
          const value=JSON.parse(Buffer.concat(chunks).toString('utf8'));
          finish(value && typeof value==='object' && !Array.isArray(value) &&
            Object.keys(value).length===2 && value.status==='ok' && value.mode==='local-lab'
            ?'reachable':'unexpected_response');
        } catch {finish('unexpected_response');}
      });
    });
    const timer=setTimeout(()=>{finish('timeout');req.destroy();},3000);
    req.once('error',()=>finish('unavailable'));
    req.end();
  });
}
/**
 * Read-only foreground check. An existing in-memory Agent session is optional;
 * no invitation is created/consumed and no credential is extracted or logged.
 */
export async function inspectAgentHealth({base,session}={}){
  checkRequirements(process.versions.node,base);
  const runtime={node:process.versions.node,sqlite:'unavailable'};
  try{await preflight(base);runtime.sqlite='ok';}catch{}
  const hub=await hubHealth(base);
  let enrollment='not_checked';
  if(session!==undefined){
    if(!session || typeof session.self!=='function') throw new Error('invalid_session');
    try{await session.self();enrollment='verified_existing_session';}
    catch{enrollment='not_verified';}
  }
  return {mode:'foreground-local-lab',runtime,hub,enrollment,
    // These describe only this process, not the host or any other process.
    process:{uptimeSeconds:Math.floor(process.uptime()),memoryMiB:Math.round(process.memoryUsage.rss()/1048576)}};
}

async function main(){
  const [mode,base,...extra]=process.argv.slice(2);
  if(extra.length||mode!=='--check')throw new Error('usage');
  const status=await inspectAgentHealth({base});
  console.log(JSON.stringify(status,null,2));
  if(status.hub!=='reachable'||status.runtime.sqlite!=='ok')process.exitCode=2;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)
  main().catch(()=>{console.error('Usage: node src/agent-health.mjs --check http://127.0.0.1:PORT (Node >=22.13).');process.exitCode=1;});
