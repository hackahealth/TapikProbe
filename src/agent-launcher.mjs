import { cli } from './agent-lab.mjs';
import { pathToFileURL } from 'node:url';

export function checkRequirements(version, base) {
  const match=/^(\d+)\.(\d+)\.(\d+)$/.exec(version);
  if (!match || Number(match[1])<22 || (Number(match[1])===22 && Number(match[2])<13))
    throw new Error('Node 22.13 or newer required (stable release).');
  const endpoint=/^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(base);
  if(!endpoint || Number(endpoint[1])>65535) throw new Error('Literal loopback endpoint required.');
  return {node:version,endpoint:base,mode:'foreground-local-lab'};
}

export async function preflight(base) {
  const checks=checkRequirements(process.versions.node,base);
  // Check real capability, not just version. No disk or network access.
  const {DatabaseSync}=await import('node:sqlite');
  const db=new DatabaseSync(':memory:');
  try{
    if(db.prepare('SELECT 1 AS ok').get().ok!==1) throw new Error('SQLite unavailable.');
  }finally{db.close();}
  return {...checks,sqlite:true};
}

async function main(){
  const [mode,base,...extra]=process.argv.slice(2);
  if(extra.length || !['--check','--consent'].includes(mode)) throw new Error('usage');
  const checks=await preflight(base);
  if(mode==='--check'){
    console.log(JSON.stringify(checks));return;
  }
  if(process.stdin.isTTY)throw new Error('private stdin required');
  console.error('Foreground local lab: explicit consent supplied. Only enrollment, self identity and token rotation. No service, remote connection or system access.');
  // Reuse the Agent's existing stdin parser and in-memory identity session.
  await cli();
}

if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href)
  main().catch(()=>{console.error('Launcher stopped. Check Node >=22.13, exact loopback URL, explicit --consent and private stdin. Do not retry uncertain enrollment/rotation.');process.exitCode=1;});
