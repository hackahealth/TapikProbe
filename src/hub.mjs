import http from 'node:http';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const digest = value => createHash('sha256').update(value).digest();
const secret = () => randomBytes(32).toString('base64url');
const safeEqual = (value, hash) => typeof value === 'string' && timingSafeEqual(digest(value), hash);
const tokenFrom = req => /^Bearer ([A-Za-z0-9_-]{32,128})$/.exec(req.headers.authorization || '')?.[1];
const reply = (res, code, payload) => {
  res.writeHead(code, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
  res.end(JSON.stringify(payload));
};
const fail = (res, code, error) => reply(res, code, {error});
async function readJson(req) {
  if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) throw Object.assign(new Error(), {status:415});
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2048) throw Object.assign(new Error(), {status:413});
    chunks.push(chunk);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (!value || Array.isArray(value) || typeof value !== 'object') throw new Error();
    return value;
  } catch { throw Object.assign(new Error(), {status:400}); }
}
export function createHub({adminToken, now = Date.now} = {}) {
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(adminToken || '')) throw new Error('Provide a random admin token of 32–128 URL-safe characters.');
  const adminHash = digest(adminToken);
  const invites = new Map(), devices = new Map();
  const view = ({id,label,enrolledAt}) => ({id,label,enrolledAt});
  const handler = async (req,res) => {
    try {
      const route = req.url;
      if (req.method === 'GET' && route === '/health') return reply(res,200,{status:'ok',mode:'local-lab'});
      const token = tokenFrom(req);
      const admin = safeEqual(token,adminHash);
      if (route === '/v1/invitations' && req.method === 'POST') {
        if (!admin) return fail(res,401,'unauthorized');
        for (const [key,item] of invites) if (item.expiresAt <= now()) invites.delete(key);
        if (invites.size >= 100 || devices.size >= 100) return fail(res,409,'capacity');
        const body = await readJson(req);
        if (invites.size >= 100 || devices.size >= 100) return fail(res,409,'capacity');
        if (Object.keys(body).length !== 1 || typeof body.label !== 'string' || !/^[\p{L}\p{N} _.-]{1,80}$/u.test(body.label)) return fail(res,400,'invalid_label');
        const invitation = secret(), expiresAt=now()+600000;
        invites.set(digest(invitation).toString('hex'),{label:body.label,expiresAt});
        return reply(res,201,{invitation,expiresAt});
      }
      if (route === '/v1/enroll' && req.method === 'POST') {
        if (!token) return fail(res,401,'unauthorized');
        const key=digest(token).toString('hex'), invite=invites.get(key);
        if (!invite || invite.expiresAt <= now()) { invites.delete(key); return fail(res,401,'unauthorized'); }
        if (devices.size >= 100) return fail(res,409,'capacity');
        invites.delete(key);
        const deviceToken=secret(), record={id:randomUUID(),label:invite.label,enrolledAt:now(),tokenHash:digest(deviceToken)};
        devices.set(record.id,record);
        return reply(res,201,{device:view(record),deviceToken});
      }
      if (route === '/v1/devices' && req.method === 'GET') {
        if (!admin) return fail(res,401,'unauthorized');
        return reply(res,200,{devices:[...devices.values()].map(view)});
      }
      if (route === '/v1/device/self' && req.method === 'GET') {
        const device=[...devices.values()].find(record=>safeEqual(token,record.tokenHash));
        if (!device) return fail(res,401,'unauthorized');
        return reply(res,200,{device:view(device)});
      }
      const match = /^\/v1\/devices\/([0-9a-f-]{36})$/.exec(route);
      if (match && req.method === 'DELETE') {
        if (!admin) return fail(res,401,'unauthorized');
        if (!devices.delete(match[1])) return fail(res,404,'not_found');
        return reply(res,200,{revoked:true});
      }
      return fail(res,404,'not_found');
    } catch (error) {
      if (!res.headersSent && !res.destroyed) fail(res,error.status || 500,'request_failed');
    }
  };
  return http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},handler);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.TAPIKPROBE_PORT || 8787);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port');
  const hub=createHub({adminToken:process.env.TAPIKPROBE_ADMIN_TOKEN});
  hub.listen(port,'127.0.0.1',()=>console.log('TapikProbe local lab listening at http://127.0.0.1:'+port));
}
