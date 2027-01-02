# Phase 0.5 — consolidated laboratory evidence

Integration date: 2 January 2027. Base: `7f97fc5e986fcc837c19263b4abc18cce21339f6`. Five independently developed branches have the exact same base. All are preserved as additional parents:
- typed synthetic Modbus map: `78a16c6765bcd8e62abe737e96c814240673cda2`;
- loopback TLS/registry enrollment binding: `6b908fe17611e00210ff396e8e1649fb3556cd18`;
- foreground Agent health and self-status: `aa2404680860e171065dca99821b6132bf9e6c0c`;
- grant-aware read-only MCP with audit checks: `52cd0154a1d6a6b4fd9561a6e0453a72598706cd`;
- approved signed-bundle local staging and re-verification: `38b36c46ff75dae55ca00f72b33bc5d8b16eafa2`.

There are 17 disjoint changed paths, 15 additions and 2 replacements (`src/tls-lab.mjs`, `src/mcp-readonly.mjs`), no deletions or overlapping branch changes. Changed source blobs exactly match the originating heads. All 32 unaffected base blobs are preserved; the evidence document is the only integration-specific addition.

| Path | Previous Git blob (if replaced) | New Git blob |
|---|---|---|
| `docs/modbus-map-lab.md` | — | `b3cbba5a7551dc16337113cc5b34b1bab24b6b3f` |
| `src/modbus-map-lab.mjs` | — | `b3cb5f788fe9db667f6cd7484d2c2fc8c79ebcdb` |
| `test/modbus-map-lab.test.mjs` | — | `cc803ae4a6f0b8603c0d84aa6f0b32b04333e95f` |
| `docs/tls-registry-lab.md` | — | `4dd1f8d127ac0b7b59a6f7f7a879244f23aac9ff` |
| `src/tls-lab.mjs` | `7098463d28eb289b2567191f9a428a44d14003de` | `0d1136792c6a702d7d70df7e99db0972e9d22d45` |
| `src/tls-registry-lab.mjs` | — | `0a09369dd973026991b7e6c75c71837eac5453de` |
| `test/tls-registry-lab.test.mjs` | — | `25c273e0d21f7ccc4e353c51cae635fbacd01fd3` |
| `docs/agent-health.md` | — | `d74aeba2162b3aa55a3251b01d886f50446563ab` |
| `src/agent-health.mjs` | — | `9a330a284861643e494ff3455fdb620f55c0a2e4` |
| `test/agent-health.test.mjs` | — | `a8b5c6bd1dbea4e0b85da2671c8f30a3bce4c209` |
| `docs/mcp-granted-lab.md` | — | `c09db916e4b4f03c3743881be7276d83faafd69c` |
| `src/mcp-granted-lab.mjs` | — | `81e0609a044bf06fbaf65f999407eb140b2a22dc` |
| `src/mcp-readonly.mjs` | `6454a1d7da780dd996060dbb3566217c5e64de0f` | `968b0309b2df9800eb614fa2f057bcd1434b456e` |
| `test/mcp-granted-lab.test.mjs` | — | `cccda745c7758058f939bb420d1f943a8465f5a1` |
| `docs/update-stage-lab.md` | — | `91cf6a57c6c0e0d28363786ed6e177f45b9fa3e3` |
| `src/update-stage-lab.mjs` | — | `befc3fc936510e664bb0bcd5abaa15918789c412` |
| `test/update-stage-lab.test.mjs` | — | `7445b0c346b0ed3038a70cccaa1f3302d902d3fc` |

## Regression evidence

Reconstructed all 49 combined candidate blobs from exact GitHub content in an isolated disposable temporary directory, using bounded batches to avoid OS argument limits. Recomputed and verified each Git object SHA-1 over exact UTF-8 bytes before staging, then again across the entire staged file set before tests. Actual full `npm test`: **80/80 passed**, zero failures and zero skips (baseline phase 0.4: 58/58). Linux Node v24.24.0, disposable OpenSSL TLS certificate fixtures. Test runner reported 3.008 seconds. The runner removed its temporary directory after the run. No dependency installation, GitHub Actions, production keys or external equipment.

Included real loopback mTLS registry mapped-device isolation/current enrollment checks; actual Agent subprocess health and self-status without enrollment; read-only MCP grant and revocation tests including revocation mid-read and audit failure; typed bounded synthetic Modbus read-only samples including zero and provenance; signed-bundle approval/staging, atomic private bytes, re-verification, corruption, symlink/hard-link and rollback-floor rejection. Prior complete registry, authentication, TLS, grant policy, audit, launcher, MCP and update verification regression included.

## Acceptance boundaries

Laboratory-only, no public exposure or deployment; all transport is loopback-only. Separate TLS-registry and grant-aware MCP entry points do not establish full production cross-service wiring, durable grant/audit enforcement, independent audit anchoring, Windows service/ACL acceptance or organizational PKI. Agent health is foreground and read-only; no remote execution, credential collection, network discovery or operating-system control. Modbus maps are synthetic fixed-register fixtures, not a live equipment driver, background polling or industrial writes. Update staging checks verified bytes and approval; no download, extraction, execution, installation, service restart or live OTA acceptance. No Windows native tests or installer, external network/industrial equipment tests, or production acceptance performed.
