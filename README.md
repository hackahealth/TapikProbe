# TapikProbe

Independent device and industrial-network management project. MIT license.

## Phase 0.2 — persistent local lab Hub

Node.js 22.13+ (no third-party dependencies; built-in SQLite). No software agent, browser control, command execution or industrial device connectivity yet. The Hub CLI is intentionally loopback-only. Without a state file, data is ephemeral. With an explicit local SQLite file, device identities, revocation and unexpired invitations survive restarts. Do not expose this lab implementation to a network, proxy or VPS.

Start (Bash, local developer machine):

```sh
export TAPIKPROBE_ADMIN_TOKEN="$(node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('base64url'))")"
npm start
```

For persistent lab mode, set `TAPIKPROBE_STATE_FILE` to a local, private SQLite file (for example `export TAPIKPROBE_STATE_FILE="$PWD/state/hub.sqlite"`) before starting. On POSIX, the file must deny access to group/other; on Windows, protect the whole state directory with a Windows ACL restricted to the Hub account and authorized administrator. Do not put this file on a network share or publish it. Back it up only to equally protected storage; restoring an old database can resurrect revoked identities. Treat backup restoration as a credential recovery event.

Tests: `npm test`

### API

All authenticated routes use an Authorization Bearer header. Tokens are generated randomly; only SHA-256 token hashes are persisted in the registry, with the admin token supplied separately. No shared device password. Keep credentials out of logs and files.

| Method and path | Authority | Result |
|---|---|---|
| GET /health | Public, loopback | Basic lab health |
| POST /v1/invitations | Admin | one-time, 10-minute invitation; JSON body `{"label":"Lab device"}` |
| POST /v1/enroll | Invitation | per-device credential and identity |
| GET /v1/devices | Admin | read-only inventory, no credentials |
| GET /v1/device/self | Device | its own identity only |
| POST /v1/device/self/rotate | Device | replace own credential; old token immediately rejected |
| DELETE /v1/devices/:id | Admin | revoke credential immediately |

Maximum 100 outstanding invitations and 100 devices. Enrollment and rotation are transactional. Save a newly issued token securely; if a rotation response is lost, the previous token cannot recover the new one. Revoke the device and enroll it again. No network targets or credential material is included in inventory. The implementation is single-tenant, with no TLS, audit chain, device certificates or production recovery workflow yet. Real deployment requires separate review and test evidence.

### Development roadmap

- Phase 1: local persistent device registry, token rotation, revocation and capacity tests implemented in 0.2; explicit owner consent, per-device certificates, secure transport, tamper-aware audit trail and cross-tenant authorization remain open.
- Phase 2: separate Windows service and consent-visible desktop companion, read-only host telemetry; narrowly scoped administrative capabilities and time-limited permissions, tested recovery and an emergency stop.
- Phase 3: model-agnostic MCP gateway and REST/OpenAPI, separate OAuth identity per user and model, tool-level permissions, local and cloud AI client compatibility. No assumption that any hosted model supports every tool.
- Phase 4: plugin SDK for industrial and network protocols. Start with Modbus TCP client/server in an isolated simulator, then add Modbus RTU gateway, OPC UA, MQTT, SNMP and device-specific drivers only after protocol-specific safety testing.
- Phase 5: approved asset inventory, diagnostic networking, Windows VPS release, signed installers, explicit authorization for sensitive operations, lab and independent security acceptance. No live industrial writes or general unrestricted remote execution in lab phases.

### Remote update lifecycle (planned acceptance gate)

- **Hub self-update:** discover compatible, approved TapikProbe GitHub Releases; use versioned, signed release packages and a signed manifest with version, platform, SHA-256, and compatibility requirements. Separate discovery, download, verification, approval and installation. Never execute arbitrary repository content or install directly from a branch.
- **Agent updates:** the Hub maintains a catalog of approved signed packages, channels and device/platform compatibility. Registered agents pull approved offers and packages over authenticated outbound TLS; support single-device and staged group rollout, maintenance windows, pause/resume and revocation. No inbound port on agents required.
- **Common safety:** verify signatures against trusted release keys, artifact hash and platform before any change, enforce role-based update permissions, use backups and an atomic staged install, health check after restart, preserve prior known-good version and roll back on failure. Log versions, approvals, progress and result without secrets; block unsigned, corrupted, downgraded or incompatible packages. Security-sensitive downgrade/recovery requires separate explicit authorization.
- **Acceptance:** isolated tests for invalid signature/hash, incompatible target, interrupted download, failed health check, rollback, persistence of settings and device identity, and staged rollout with retry/idempotency. Validate actual Windows service/interrupted-reboot behavior before release. No updater runtime or remote deployment is implemented in Phase 0.2.

TapikProbe is independent from TaskMAN and TAPIK Monitoring.
