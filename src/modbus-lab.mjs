// Phase 4 lab-only read-only synthetic Modbus TCP. No configurable network target.
import net from 'node:net';
import { randomInt } from 'node:crypto';

const HOST = '127.0.0.1';
const TIMEOUT = 1000;
const LIMIT = 16;
const UNIT = 1;
const FIXTURE = Object.freeze({
  3: Object.freeze([2301, 2303, 2299, 510, 511, 512, 0, 100, 5000, 0, 0, 0, 1, 2, 3, 4]),
  4: Object.freeze([250, 450, 0, 100, 5000, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8])
});
function intRange(n, lo, hi) {
  return Number.isInteger(n) && n >= lo && n <= hi;
}
function header(tid, unit, pdu) {
  const b = Buffer.alloc(7 + pdu.length);
  b.writeUInt16BE(tid, 0);
  b.writeUInt16BE(0, 2);
  b.writeUInt16BE(pdu.length + 1, 4);
  b[6] = unit;
  pdu.copy(b, 7);
  return b;
}
export function handleLabFrame(request) {
  if (!Buffer.isBuffer(request) || request.length < 8 || request.length > 260 ||
      request.readUInt16BE(2) !== 0 || request.readUInt16BE(4) !== request.length - 6 ||
      request[6] !== UNIT) return null;
  const tid = request.readUInt16BE(0);
  const fn = request[7];
  const exception = (code) => header(tid, UNIT, Buffer.from([fn | 0x80, code]));
  if (fn !== 3 && fn !== 4) return exception(1);
  if (request.length !== 12) return exception(3);
  const start = request.readUInt16BE(8);
  const count = request.readUInt16BE(10);
  if (!intRange(count, 1, LIMIT)) return exception(3);
  if (start + count > FIXTURE[fn].length) return exception(2);
  const pdu = Buffer.alloc(2 + count * 2);
  pdu[0] = fn;
  pdu[1] = count * 2;
  for (let i = 0; i < count; i++) pdu.writeUInt16BE(FIXTURE[fn][start + i], 2 + i * 2);
  return header(tid, UNIT, pdu);
}
function makeRequest(fn, start, count, tid) {
  if ((fn !== 3 && fn !== 4) || !intRange(start, 0, LIMIT - 1) ||
      !intRange(count, 1, LIMIT) || start + count > LIMIT) throw new RangeError('Outside synthetic read map');
  const pdu = Buffer.alloc(5);
  pdu[0] = fn;
  pdu.writeUInt16BE(start, 1);
  pdu.writeUInt16BE(count, 3);
  return header(tid, UNIT, pdu);
}
function parseResponse(response, tid, fn, count) {
  if (response.length !== 9 + count * 2 || response.readUInt16BE(0) !== tid ||
      response.readUInt16BE(2) !== 0 || response.readUInt16BE(4) !== response.length - 6 ||
      response[6] !== UNIT || response[7] !== fn || response[8] !== count * 2) throw new Error('Invalid lab response');
  return Array.from({length: count}, (_, i) => response.readUInt16BE(9 + i * 2));
}
function readOnce(port, fn, start, count) {
  const tid = randomInt(65536);
  const request = makeRequest(fn, start, count, tid);
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({host: HOST, port});
    let response = Buffer.alloc(0);
    const timer = setTimeout(() => socket.destroy(new Error('Lab response timeout')), TIMEOUT);
    socket.on('error', reject);
    socket.on('connect', () => socket.write(request));
    socket.on('data', chunk => {
      if (response.length + chunk.length > 41) return socket.destroy(new Error('Oversized lab response'));
      response = Buffer.concat([response, chunk]);
    });
    socket.on('end', () => {
      try { resolve(parseResponse(response, tid, fn, count)); } catch (e) { reject(e); }
    });
    socket.on('close', () => { clearTimeout(timer); reject(new Error('Lab socket closed')); });
  });
}
// Returns a closure bound only to its own ephemeral simulator. This is intentionally not a general equipment client.
export async function startModbusLab() {
  const sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    const timer = setTimeout(() => socket.destroy(), TIMEOUT);
    socket.on('close', () => { clearTimeout(timer); sockets.delete(socket); });
    let buffer = Buffer.alloc(0);
    let answered = false;
    socket.on('data', chunk => {
      if (answered || buffer.length + chunk.length > 260) return socket.destroy();
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length < 7) return;
      const length = buffer.readUInt16BE(4) + 6;
      if (length < 8 || length > 260 || buffer.length > length) return socket.destroy();
      if (buffer.length < length) return;
      answered = true;
      const response = handleLabFrame(buffer);
      if (!response) return socket.destroy();
      socket.end(response);
    });
  });
  server.maxConnections = 16;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, HOST, () => { server.removeListener('error', reject); resolve(); });
  });
  const port = server.address().port;
  let closed = false;
  return Object.freeze({
    async read({functionCode = 3, start = 0, count = 1} = {}) {
      if (closed) throw new Error('Lab closed');
      return readOnce(port, functionCode, start, count);
    },
    async close() {
      if (closed) return;
      closed = true;
      for (const socket of sockets) socket.destroy();
      await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
    }
  });
}
