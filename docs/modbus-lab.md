# Phase 4 read-only Modbus TCP lab

This is a synthetic integration fixture, **not an equipment driver or industrial-network gateway**. No LAN address, target port, credentials, device discovery, remote control, Hub endpoint or writes are provided.

```js
import { startModbusLab } from './src/modbus-lab.mjs';
const lab = await startModbusLab();
try {
  const values = await lab.read({ functionCode: 3, start: 0, count: 3 });
  console.log(values); // [2301,2303,2299] synthetic values only
} finally {
  await lab.close();
}
```

- Ephemeral port on IPv4 loopback only; client closure is bound to the port established by its own simulator. No target parameter or network deployment.
- Unit 1, function 03 and 04, zero-based addresses 0 through 15 in two fixed immutable register arrays, count 1–16 wholly within map. No real units or field values are implied.
- MBAP transaction/protocol/length/unit validated. Modbus exceptions: 01 unsupported function, 02 out-of-map address, 03 invalid quantity or PDU length; invalid transport framing/unit is dropped. All write functions rejected.
- One frame per connection, partial request buffering bounded to 260 bytes, response bounded to 41 bytes, hard 1-second connection lifetime; up to 16 concurrent connections. No retries or background polling.
- Run `node --test test/modbus-lab.test.mjs` or `npm test` (Node 22.13+). Real loopback tests and fixture tests; no actual device, router, VLAN, Windows, deployment, or operational acceptance.
- A future independently reviewed driver would need explicit equipment ownership/authorization, per-target allowlists, read-only mapping and rate limit, authenticated transport to the agent, deployment/field isolation and device-specific tests. No industrial writes are implied.
