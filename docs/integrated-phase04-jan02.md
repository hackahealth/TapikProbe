# Phase 0.4 — consolidated laboratory evidence

Integration date: 2 January 2027. Base: `5410506248d02229c6bbcf75497909b51cffc048`. Four independently developed branches have the exact same base, with no overlapping changed paths or deleted/replaced base files:
- loopback mTLS: `40d0adfcc72f297eaf6d0c5a5378447ee52aa3e9`;
- default-deny short-lived, per-device/per-tool grants: `dce2cfa9cbfa19a89a89b8f040d62b5c39b92ca9`;
- bounded hash-chain audit and anchored tamper checks: `f0dc7645b377c3703142f030fade03b32e45516a`;
- foreground agent launcher and local runtime preflight: `3c42b02f1e9ea62e694c1fa3964a43433ae4a045`.

The integration retains all 21 baseline Git blobs and adds the 12 exact branch blobs listed below. All four branch commits are preserved as additional parents; no source changes beyond the four branch contributions. This document is the only integration-specific addition.

| Path | Git blob SHA-1 |
|---|---|
| `docs/tls-lab.md` | `25d3a26971f54e025fa4d0aee72fb688375793c9` |
| `src/tls-lab.mjs` | `7098463d28eb289b2567191f9a428a44d14003de` |
| `test/tls-lab.test.mjs` | `1ba1f1208957d883b6ee170a1e32537d1fd21fba` |
| `docs/grant-policy-lab.md` | `7b0eee1fc91efc1a5801f8cc676da346823e00a5` |
| `src/grant-policy.mjs` | `3e3be83c2f4704543620a62b90006dfc02fb31bf` |
| `test/grant-policy.test.mjs` | `f451253836cef3101df6afc56fba1fe35dd0c5c0` |
| `docs/audit-lab.md` | `36c8e97805d2136d68567e9cf65da0ea242c1669` |
| `src/audit-lab.mjs` | `4e250dd4c5b140b2e939f0c1ab7ca8b770f3c4c7` |
| `test/audit-lab.test.mjs` | `f7d104e5827b1c2093d5ffb31fbda3add9701269` |
| `docs/windows-agent-launcher.md` | `87f61f26e829e9957a35db202c308c4ad702fe15` |
| `src/agent-launcher.mjs` | `55f5038cc26891a0de0f97b73208761b8de6d135` |
| `test/agent-launcher.test.mjs` | `cd10cd22ebc3c599a20408389f07c05caf9ceb1b` |

## Regression evidence

Reconstructed the complete candidate source tree from authenticated GitHub text blobs in a disposable isolated directory. Before execution, recalculated each Git object SHA-1 over its exact UTF-8 bytes (`blob <length>\0<bytes>`); all 33 source/document blobs matched the expected IDs. Baseline 37/37, combined `npm test` 58/58 successful, zero failures, zero skips. Node v24.24.0 on Linux; OpenSSL 3.5.10. Combined runner reported 5.005 seconds of tests. No dependencies installed or Actions invoked. Temporary test directories and disposable certificates were cleaned up by the tests/runner.

Included actual loopback HTTPS mTLS handshake and negative checks for missing, unknown, untrusted and revoked peer certificates; independent explicit grant checks for scope, expiry, revocation, capacity and clock errors; audit hash-chain/checkpoint tamper checks; actual foreground launcher and local SQLite preflight; existing full loopback HTTP enrollment, scoped MCP, synthetic Modbus read-only, registry restart/revocation/permissions and signed update verification tests.

## Acceptance boundaries

Laboratory-only, not production release. The TLS harness, grants and audit are independent primitives; no Hub or MCP wiring, production TLS identity issuance/renewal, durable grant/audit enforcement or external audit anchor, deployment or operating-system administration has been implemented here. The launcher is a foreground Node CLI tested on Linux, **not an EXE, Windows service, Windows ACL validation or Windows acceptance**. No real network equipment, production certificate/keys, remote execution, device control, installation or deployment. Existing loopback and read-only protections remain. No claim that test success establishes operational approval.
