# TapikProbe

Independent device and industrial-network management project. MIT license.

## Phase 0.1 — local lab Hub

Node.js 22+ (no third-party dependencies). No software agent, browser control, command execution or industrial device connectivity yet. The Hub is intentionally loopback-only; data lives in memory, and restart revokes all invitations and device identities. Do not expose this lab implementation to a network, proxy or VPS.

Start (Bash, local developer machine):

```sh
export TAPIKPROBE_ADMIN_TOKEN="$(node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))")"
npm start
```

Tests: `npm test`

### API

All authenticated routes use an Authorization Bearer header. Tokens are generated randomly, held in memory as hashes; no shared device password. Keep credentials out of logs and files.

| Method and path | Authority | Result |
|---|---|---|
| GET /health | Public, loopback | Basic lab health |
| POST /v1/invitations | Admin | one-time, 10-minute invitation; JSON body `{"label":"Lab device"}` |
| POST /v1/enroll | Invitation | per-device credential and identity |
| GET /v1/devices | Admin | read-only inventory, no credentials |
| GET /v1/device/self | Device | its own identity only |
| DELETE /v1/devices/:id | Admin | revoke credential immediately |

Maximum 100 outstanding invitations and 100 devices; no persistent credentials or network targets. Real deployment requires separate review and test evidence.

### Development roadmap

- Phase 1: persistent device registry, explicit owner consent, per-device certificates, secure transport, credential rotation and revocation, tamper-aware audit trail, tests for cross-tenant authorization and limits.
- Phase 2: separate Windows service and consent-visible desktop companion, read-only host telemetry; narrowly scoped administrative capabilities and time-limited permissions, tested recovery and an emergency stop.
- Phase 3: model-agnostic MCP gateway and REST/OpenAPI, separate OAuth identity per user and model, tool-level permissions, local and cloud AI client compatibility. No assumption that any hosted model supports every tool.
- Phase 4: plugin SDK for industrial and network protocols. Start with Modbus TCP client/server in an isolated simulator, then add Modbus RTU gateway, OPC UA, MQTT, SNMP and device-specific drivers only after protocol-specific safety testing.
- Phase 5: approved asset inventory, diagnostic networking, Windows VPS release, signed installers, explicit authorization for sensitive operations, lab and independent security acceptance. No live industrial writes or general unrestricted remote execution in lab phases.

TapikProbe is independent from TaskMAN and TAPIK Monitoring.
