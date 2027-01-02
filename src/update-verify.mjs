/**
 * Offline verification only. No fetching, extraction, execution, installation, or state mutation.
 * The caller must pin the trust policy outside the update channel and persist the
 * installed sequence/version in protected local state. Verification is not approval.
 */
import { createHash, createPublicKey, verify } from 'node:crypto';

const DOMAIN = Buffer.from('TapikProbe update manifest v1\0', 'ascii');
const FIELDS = ['schema','publisher','component','channel','platform','version','sequence','issuedAt','expiresAt','size','sha256'];
const HEX64 = /^[a-f0-9]{64}$/;
const MAX_MANIFEST = 4096;
const MAX_BUNDLE = 128 * 1024 * 1024;
const MAX_VALIDITY = 30 * 24 * 60 * 60;
const COMPONENTS = ['hub', 'agent'];
const CHANNELS = ['stable', 'beta'];
const PLATFORMS = ['win32-x64', 'linux-x64', 'linux-arm64'];
function reject(reason) { throw new Error('update verification failed: ' + reason); }
function uint(n) { return Number.isSafeInteger(n) && n >= 0; }
function versionParts(v) {
  if (typeof v !== 'string' || !/^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/.test(v)) reject('version format');
  return v.split('.').map(Number);
}
function newer(v, old) {
  const x = versionParts(v), y = versionParts(old);
  for (let i=0;i<3;i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
}
function publisherValid(p) { return typeof p === 'string' && /^[a-z0-9][a-z0-9.-]{0,63}$/.test(p); }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }

// Canonical encoding is a fixed field order, no whitespace, JSON UTF-8. Reject
// alternate encodings (including duplicates), so no parser ambiguity is signed.
export function canonicalManifest(m) {
  if (m === null || typeof m !== 'object' || Array.isArray(m) ||
      Object.keys(m).length !== FIELDS.length || FIELDS.some(k => !Object.hasOwn(m,k))) reject('manifest shape');
  if (m.schema !== 1 || !publisherValid(m.publisher) ||
      !COMPONENTS.includes(m.component) || !CHANNELS.includes(m.channel) ||
      !PLATFORMS.includes(m.platform) || !uint(m.sequence) || m.sequence === 0 ||
      !uint(m.issuedAt) || !uint(m.expiresAt) || m.issuedAt >= m.expiresAt ||
      m.expiresAt - m.issuedAt > MAX_VALIDITY ||
      !uint(m.size) || m.size === 0 || m.size > MAX_BUNDLE ||
      typeof m.sha256 !== 'string' || !HEX64.test(m.sha256)) reject('manifest fields');
  versionParts(m.version);
  return Buffer.from(JSON.stringify(Object.fromEntries(FIELDS.map(k=>[k,m[k]]))), 'utf8');
}
export function publicKeyFingerprint(publicKey) {
  // Reject private keys even if a public part could be derived from them.
  let key;
  if (typeof publicKey === 'string') {
    if (!/^-----BEGIN PUBLIC KEY-----\r?\n[\s\S]+\r?\n-----END PUBLIC KEY-----\s*$/.test(publicKey)) reject('public key required');
    try { key = createPublicKey(publicKey); } catch { reject('invalid public key'); }
  } else { key = publicKey; }
  if (key?.type !== 'public' || key.asymmetricKeyType !== 'ed25519') reject('Ed25519 public key required');
  return {key, fingerprint: digest(key.export({format:'der', type:'spki'}))};
}

// The trusted publisher, key fingerprint, scope and installed state must come
// from local policy, never from downloaded or provided manifest bytes.
export function verifyUpdate({manifestBytes, signature, bundleBytes, policy, now = Math.floor(Date.now()/1000)}) {
  if (!policy || !publisherValid(policy.publisher) ||
      !COMPONENTS.includes(policy.component) || !CHANNELS.includes(policy.channel) ||
      !PLATFORMS.includes(policy.platform) || !uint(policy.installedSequence) ||
      typeof policy.keyFingerprint !== 'string' || !HEX64.test(policy.keyFingerprint) || !uint(now)) reject('trusted policy required');
  versionParts(policy.installedVersion);
  if (!Buffer.isBuffer(manifestBytes) || manifestBytes.length === 0 || manifestBytes.length > MAX_MANIFEST ||
      !Buffer.isBuffer(signature) || signature.length !== 64 ||
      !Buffer.isBuffer(bundleBytes) || bundleBytes.length === 0 || bundleBytes.length > MAX_BUNDLE) reject('input bounds');
  const {key, fingerprint} = publicKeyFingerprint(policy.publicKey);
  if (fingerprint !== policy.keyFingerprint) reject('untrusted key');
  // Authentication precedes parsing.
  if (!verify(null, Buffer.concat([DOMAIN,manifestBytes]), key, signature)) reject('signature');
  let m;
  try { m = JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(manifestBytes)); }
  catch { reject('manifest encoding'); }
  if (!canonicalManifest(m).equals(manifestBytes)) reject('noncanonical manifest');
  for (const k of ['publisher','component','channel','platform']) if (m[k] !== policy[k]) reject('target mismatch');
  if (now < m.issuedAt || now >= m.expiresAt) reject('manifest not currently valid');
  if (m.sequence <= policy.installedSequence || !newer(m.version,policy.installedVersion)) reject('rollback or replay');
  if (bundleBytes.length !== m.size || digest(bundleBytes) !== m.sha256) reject('bundle integrity');
  return Object.freeze({...m, keyFingerprint:fingerprint, status:'verified-only'});
}
