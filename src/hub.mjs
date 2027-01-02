import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { createRegistry } from './registry.mjs';
import { pathToFileURL } from 'node:url';
const digest = value => createHash('sha256').update(value).digest();
const safeEqual = (value, hash) => typeof value === 'string' && timingSafeEqual(digest(value), hash);
const tokenFrom = req => {
  const values = req.headersDistinct.authorization || [];
  return values.length === 1 ? /^Bearer ([A-Za-z0-9_-]{32,128})$/.exec(values[0])?.[1] : undefined;
};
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
export function createHub({adminToken, now = Date.now, registryFile = ":memory:"} = {}) {
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(adminToken || '')) throw new Error('Provide a random admin token of 32–128 URL-safe characters.');
  const adminHash = digest(adminToken);
  const registry = createRegistry({file:registryFile,now});
  const sendResult = (res,result) => result.error ? fail(res,result.status,result.error) : reply(res,result.status,result.body);
  const handler = async (req,res) => {
    try {
      // Local lab is not a reverse-proxy service. Require the exact loopback
      // authority to reject DNS rebinding/Host spoofing and forwarded requests.
      const host = req.headersDistinct.host || [];
      if (req.socket.remoteAddress !== '127.0.0.1' ||
          host.length !== 1 || host[0] !== '127.0.0.1:'+req.socket.localPort ||
          ['forwarded','x-forwarded-for','x-forwarded-host','x-forwarded-proto','origin'].some(name=>req.headersDistinct[name])) {
        return fail(res,403,'local_lab_only');
      }
      const route = req.url;
      if (req.method === 'GET' && route === '/health') return reply(res,200,{status:'ok',mode:'local-lab'});
      const token = tokenFrom(req);
      const admin = safeEqual(token,adminHash);
      if (route === '/v1/invitations' && req.method === 'POST') {
        if (!admin) return fail(res,401,'unauthorized');
        const body = await readJson(req);
        if (Object.keys(body).length !== 1 || typeof body.label !== 'string' || !/^[\p{L}\p{N} _.-]{1,80}$/u.test(body.label)) return fail(res,400,'invalid_label');
        return sendResult(res,registry.invite(body.label));
      }
      if (route === '/v1/enroll' && req.method === 'POST') {
        if (!token) return fail(res,401,'unauthorized');
        return sendResult(res,registry.enroll(token));
      }
      if (route === '/v1/devices' && req.method === 'GET') {
        if (!admin) return fail(res,401,'unauthorized');
        return reply(res,200,{devices:registry.list()});
      }
      if (route === '/v1/device/self' && req.method === 'GET') {
        const device=registry.self(token);
        if (!device) return fail(res,401,'unauthorized');
        return reply(res,200,{device});
      }
      if (route === '/v1/device/self/rotate' && req.method === 'POST') {
        return sendResult(res,registry.rotate(token));
      }
      const match = /^\/v1\/devices\/([0-9a-f-]{36})$/.exec(route);
      if (match && req.method === 'DELETE') {
        if (!admin) return fail(res,401,'unauthorized');
        if (!registry.revoke(match[1])) return fail(res,404,'not_found');
        return reply(res,200,{revoked:true});
      }
      return fail(res,404,'not_found');
    } catch (error) {
      if (!res.headersSent && !res.destroyed) fail(res,error.status || 500,'request_failed');
    }
  };
  const server = http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},handler);
  // Enforce loopback for programmatic callers as well as the CLI. Arbitrary
  // handles, implicit addresses and Unix sockets are not supported in this lab.
  const listen = server.listen.bind(server);
  server.listen = (port, host, callback) => {
    if (!Number.isInteger(port) || port < 0 || port > 65535 ||
        host !== '127.0.0.1' || (callback !== undefined && typeof callback !== 'function')) {
      throw new Error('Local lab requires an explicit 127.0.0.1 TCP bind');
    }
    return listen(port,host,callback);
  };
  server.once('close',()=>registry.close());
  return server;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.TAPIKPROBE_PORT || 8787);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port');
  const hub=createHub({adminToken:process.env.TAPIKPROBE_ADMIN_TOKEN,registryFile:process.env.TAPIKPROBE_STATE_FILE || ":memory:"});
  hub.listen(port,'127.0.0.1',()=>console.log('TapikProbe local lab listening at http://127.0.0.1:'+port));
}
