import { startTlsLab } from './tls-lab.mjs';

const deviceUuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/**
 * Local-only enrollment identity bridge. The registry handle is supplied by
 * the trusted same-process owner, never over HTTP. The peer sends no device ID
 * or registry/admin credentials; its certificate pin determines the identity.
 * Registry ownership/lifetime stays with the caller.
 */
export async function startTlsRegistryLab({registry,ca,cert,key,port=0,bindings}={}) {
  if (!registry || typeof registry.list!=='function') throw new Error('Explicit local registry required');
  if (!Array.isArray(bindings) || bindings.length<1 || bindings.length>100) throw new Error('Explicit device bindings required');
  const enrolled=deviceId=>{
    try {
      const current=registry.list();
      return Array.isArray(current) && current.filter(device=>device?.id===deviceId).length===1;
    } catch { return false; }
  };
  const peers=bindings.map(binding=>{
    if (!binding || typeof binding.deviceId!=='string' || !deviceUuid.test(binding.deviceId) ||
        !enrolled(binding.deviceId)) throw new Error('Binding requires a current enrolled device UUID');
    return {id:binding.deviceId,fingerprint:binding.fingerprint};
  });
  return startTlsLab({ca,cert,key,port,peers,peerEnrollmentCheck:enrolled});
}
