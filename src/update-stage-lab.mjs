/** POSIX-only isolated temporary staging lab. Never executes/installs bytes. */
import * as fs from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import {tmpdir} from 'node:os';
import {isAbsolute,join,relative,resolve,sep} from 'node:path';
import {verifyUpdate} from './update-verify.mjs';
const MAGIC=Buffer.from('TPSTG001','ascii');
const MAX_MANIFEST=4096, MAX_BUNDLE=128*1024*1024;
const MAX_ENVELOPE=MAGIC.length+4+64+MAX_MANIFEST+MAX_BUNDLE;
const FINAL='verified-update.bin';
const fail=reason=>{throw new Error('update staging: '+reason);};
const sha=b=>createHash('sha256').update(b).digest('hex');
const hex=v=>typeof v==='string' && /^[a-f0-9]{64}$/.test(v);

function directory(path) {
  // Restrict to direct child of the system temp root AND caller-owned
  // 0700 directory. No path supplied in manifest, no configurable filenames.
  if(process.platform==='win32'||typeof process.getuid!=='function'||!fs.constants.O_NOFOLLOW)fail('POSIX lab only');
  if(typeof path!=='string'||!isAbsolute(path)||resolve(path)!==path)fail('canonical directory required');
  const root=fs.realpathSync(tmpdir()), rel=relative(root,path);
  if(!rel||rel==='..'||rel.startsWith('..'+sep)||isAbsolute(rel)||rel.includes(sep))fail('temporary directory required');
  const rootStat=fs.statSync(root);
  if(!rootStat.isDirectory()||![0,process.getuid()].includes(rootStat.uid)||((rootStat.mode&0o022)&&!(rootStat.mode&0o1000)))fail('unsafe temporary root');
  if(fs.realpathSync(path)!==path)fail('symlink directory');
  const st=fs.lstatSync(path);
  if(!st.isDirectory()||st.isSymbolicLink()||st.uid!==process.getuid()||(st.mode&0o7777)!==0o700)fail('private directory required');
  return path;
}
function exactApproval(approval,request){
  if(!approval||Object.getPrototypeOf(approval)!==Object.prototype||Reflect.ownKeys(approval).length!==3||
    !['confirmed','manifestSha256','bundleSha256'].every(k=>{const d=Object.getOwnPropertyDescriptor(approval,k);return d&&Object.hasOwn(d,'value');})||
    approval.confirmed!==true||approval.manifestSha256!==request.manifestSha256||approval.bundleSha256!==request.bundleSha256)fail('explicit matching approval required');
}
function inputs({manifestBytes,signature,bundleBytes,policy,now}){
  // Copy bounded byte input before verification, with no callbacks between
  // verification and staging. The caller must not provide hostile policy objects.
  if(!Buffer.isBuffer(manifestBytes)||!manifestBytes.length||manifestBytes.length>MAX_MANIFEST||
     !Buffer.isBuffer(signature)||signature.length!==64||!Buffer.isBuffer(bundleBytes)||!bundleBytes.length||bundleBytes.length>MAX_BUNDLE)fail('input bounds');
  return {manifestBytes:Buffer.from(manifestBytes),signature:Buffer.from(signature),bundleBytes:Buffer.from(bundleBytes),policy,now};
}
function requestFor(i,receipt){
  return Object.freeze({status:'approval-required',publisher:receipt.publisher,component:receipt.component,channel:receipt.channel,
    platform:receipt.platform,version:receipt.version,sequence:receipt.sequence,size:receipt.size,
    manifestSha256:sha(i.manifestBytes),bundleSha256:receipt.sha256});
}
export function previewStage(input){
  const i=inputs(input);return requestFor(i,verifyUpdate(i));
}
function envelope(i){
  const n=Buffer.alloc(4);n.writeUInt32BE(i.manifestBytes.length);
  return Buffer.concat([MAGIC,n,i.signature,i.manifestBytes,i.bundleBytes]);
}
function result(i,verified,bytes){
  return Object.freeze({status:'staged-only',publisher:verified.publisher,component:verified.component,channel:verified.channel,platform:verified.platform,
    version:verified.version,sequence:verified.sequence,size:verified.size,keyFingerprint:verified.keyFingerprint,
    manifestSha256:sha(i.manifestBytes),bundleSha256:verified.sha256,envelopeSha256:sha(bytes)});
}
/** Stage exactly one opaque envelope, without replacement. Hard-link publish
 * of fully written temp file is atomic on a supported local filesystem.
 * The caller must choose a fresh private directory and authorize explicitly.
 */
export function stageUpdate({directory:path,approval,...input}){
  const i=inputs(input), verified=verifyUpdate(i);
  exactApproval(approval,requestFor(i,verified));
  const root=directory(path), bytes=envelope(i);
  const target=join(root,FINAL), temporary=join(root,'.stage-'+randomUUID());
  let fd, created=false;
  try {
    fd=fs.openSync(temporary,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
    created=true;
    const st=fs.fstatSync(fd);
    if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o7777)!==0o600||st.nlink!==1)fail('private staging file required');
    fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);fs.closeSync(fd);fd=undefined;
    directory(root);
    fs.linkSync(temporary,target); // fails if target already exists, including symlink
    fs.unlinkSync(temporary);created=false;
    const dirFd=fs.openSync(root,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
    try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
    return result(i,verified,bytes);
  }finally{
    if(fd!==undefined)fs.closeSync(fd);
    // Only delete this invocation's random temp name; never delete existing final.
    try{if(created)fs.unlinkSync(temporary);}catch(e){if(e.code!=='ENOENT')throw e;}
  }
}
function readEnvelope(root){
  const file=join(root,FINAL);
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const before=fs.fstatSync(fd);
    if(!before.isFile()||before.uid!==process.getuid()||(before.mode&0o7777)!==0o600||before.nlink!==1||
       before.size< MAGIC.length+4+64+2 || before.size>MAX_ENVELOPE)fail('invalid staged file');
    const bytes=Buffer.alloc(before.size);
    let offset=0;
    while(offset<bytes.length){
      const read=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
      if(!read)fail('truncated staged file');
      offset+=read;
    }
    const after=fs.fstatSync(fd);
    if(after.size!==before.size||after.mtimeMs!==before.mtimeMs||after.ctimeMs!==before.ctimeMs||after.nlink!==1)fail('changed staged file');
    directory(root);
    const current=fs.lstatSync(file);
    if(current.isSymbolicLink()||current.dev!==before.dev||current.ino!==before.ino)fail('replaced staged file');
    return bytes;
  }finally{fs.closeSync(fd);}
}
/** Re-read actual bytes, compare original trusted receipt, and re-verify
 * signature, scope, validity and rollback against CURRENT policy.
 */
export function reverifyStage({directory:path,receipt,policy,now}){
  if(!receipt||receipt.status!=='staged-only'||!hex(receipt.envelopeSha256))fail('trusted receipt required');
  const bytes=readEnvelope(directory(path));
  if(sha(bytes)!==receipt.envelopeSha256)fail('staged envelope digest mismatch');
  if(!bytes.subarray(0,MAGIC.length).equals(MAGIC))fail('envelope magic');
  const length=bytes.readUInt32BE(MAGIC.length), start=MAGIC.length+4;
  if(!length||length>MAX_MANIFEST||bytes.length<=start+64+length||bytes.length-start-64-length>MAX_BUNDLE)fail('envelope bounds');
  const i={signature:bytes.subarray(start,start+64),manifestBytes:bytes.subarray(start+64,start+64+length),bundleBytes:bytes.subarray(start+64+length),policy,now};
  const verified=verifyUpdate(i), expected=result(i,verified,bytes);
  if(Reflect.ownKeys(receipt).length!==Object.keys(expected).length||Object.keys(expected).some(k=>!Object.hasOwn(receipt,k)||receipt[k]!==expected[k]))fail('receipt mismatch');
  return expected;
}
