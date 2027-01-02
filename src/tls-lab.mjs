import https from 'node:https';
import { X509Certificate, constants } from 'node:crypto';

const identityPattern = /^[A-Za-z0-9._-]{1,64}$/;
function fingerprint(value) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/i.test(value)) throw new Error('Invalid peer fingerprint');
  return value.toLowerCase();
}

/** Derive an identifier from a public certificate, never from a private key. */
export function certificateFingerprint(pem) {
  return new X509Certificate(pem).fingerprint256.replaceAll(':','').toLowerCase();
}

/**
 * Standalone local lab; no Hub state, remote command routes or public listener.
 * CA/server credentials are supplied by the operator. An admitted peer must
 * pass TLS verification and be individually pinned to an explicit identity.
 */
export async function startTlsLab({ca,cert,key,peers=[],port=0,peerEnrollmentCheck}={}) {
  for (const material of [ca,cert,key]) {
    if ((!Buffer.isBuffer(material) && typeof material !== 'string') || material.length===0)
      throw new Error('Explicit CA, server certificate and key are required');
  }
  if (!Array.isArray(peers) || peers.length>100) throw new Error('Invalid peers');
  if (!Number.isInteger(port) || port<0 || port>65535) throw new Error('Invalid port');
  if (peerEnrollmentCheck !== undefined && typeof peerEnrollmentCheck !== 'function') throw new Error('Invalid enrollment check');
  const allowed=new Map(), identities=new Set();
  for (const peer of peers) {
    if (!peer || typeof peer.id!=='string' || !identityPattern.test(peer.id)) throw new Error('Invalid peer identity');
    const fp=fingerprint(peer.fingerprint);
    if (allowed.has(fp) || identities.has(peer.id)) throw new Error('Duplicate peer');
    allowed.set(fp,peer.id);
    identities.add(peer.id);
  }
  function reply(res,status,body) {
    res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'});
    res.end(JSON.stringify(body));
  }
  const server=https.createServer({
    ca,cert,key,minVersion:'TLSv1.2',requestCert:true,rejectUnauthorized:true,
    secureOptions:constants.SSL_OP_NO_TICKET,
    handshakeTimeout:3000,requestTimeout:5000,headersTimeout:3000,maxHeaderSize:8192
  },(req,res)=>{
    const socket=req.socket;
    // CA validation occurs during TLS setup. Independently validate the
    // certificate fingerprint on every request, including reused sockets.
    const fp=socket.getPeerCertificate()?.fingerprint256?.replaceAll(':','').toLowerCase();
    const id=allowed.get(fp);
    if (!socket.authorized || socket.remoteAddress!=='127.0.0.1' || !id)
      return reply(res,403,{error:'unauthorized_peer'});
    const hosts=req.headersDistinct.host || [];
    if (hosts.length!==1 || hosts[0]!=='127.0.0.1:'+socket.localPort ||
        ['forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto','origin'].some(name=>req.headersDistinct[name]))
      return reply(res,403,{error:'local_lab_only'});
    if (req.method!=='GET' || req.url!=='/v1/identity' ||
        req.headers['transfer-encoding'] || (req.headers['content-length'] && req.headers['content-length']!=='0'))
      return reply(res,404,{error:'not_found'});
    // Optional owner-local synchronous guard; only literal true passes.
    // Exceptions, invalid results and unknown enrollment are indistinguishable.
    if (peerEnrollmentCheck !== undefined) {
      let enrolled=false;
      try {
        const result=peerEnrollmentCheck(id);
        // A mistaken async guard cannot authorize or crash the server.
        if (result instanceof Promise) result.catch(()=>{});
        enrolled=result===true;
      } catch {}
      if (!enrolled) return reply(res,403,{error:'unauthorized_peer'});
    }
    return reply(res,200,{status:'ok',peer:{id},mode:'local-mtls-lab'});
  });
  server.maxConnections=32;
  server.setTimeout(5000,socket=>socket.destroy());
  // Do not expose the HTTP server object or arbitrary bind options.
  await new Promise((resolve,reject)=>{
    server.once('error',reject);server.listen(port,'127.0.0.1',()=>{server.off('error',reject);resolve();});
  });
  return Object.freeze({
    port:server.address().port,
    // Local owner operation; no network route grants or revokes peers.
    revokePeer:fp=>allowed.delete(fingerprint(fp)),
    close:()=>new Promise((resolve,reject)=>{
      server.close(error=>error?reject(error):resolve());
      server.closeAllConnections();
    })
  });
}
