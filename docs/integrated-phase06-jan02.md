# Phase 0.6 — integrated source laboratory candidate

2 January 2027. Base `5de1d01069591f11a1eb83ca29e447bba546e0a2`. Three directly descended, disjoint branch contributions:
- self-contained foreground sandbox demo: `0278e9cca46134119166cd8b0e4fb6cae9676ffc`;
- Persian local quickstart: `e736995fb4528e92c0c485270f954d2fe00b15e7`;
- independent security review remediation (proxy-safe direct loopback): `55734eba1d4c4191a8cd347832d54042fd7c8e74`.

All three commits preserved as additional parents. Six disjoint changed paths: four additions and two replacements (MCP source/test), no deletions. The 48 unchanged base blobs are preserved. Evidence document is the only integration-specific addition.

| Path | Previous Git blob (if replaced) | New Git blob |
|---|---|---|
| `docs/sandbox-demo.md` | — | `6f7e67fb9a896768551d0a831e1b95ac85edb4d5` |
| `src/sandbox-demo.mjs` | — | `203ae496614e7d81506eeda95472b794f1ef99f0` |
| `test/sandbox-demo.test.mjs` | — | `781401605d81dde94ce92e087b0d40942ab7190d` |
| `docs/quickstart-fa.md` | — | `0cd5c449ff28a4114d70639cd5a0d65a88a5ba63` |
| `src/mcp-readonly.mjs` | `968b0309b2df9800eb614fa2f057bcd1434b456e` | `07ea12730cc1c37650ea797748150ce293f4130e` |
| `test/mcp-readonly.test.mjs` | `4a8a8edbf01e5c83bc9f56b0726c8f68387df7e6` | `23f0f987158b5730759169a6ca28153d9a03de53` |

## Quick evaluation, no installation or deployment

From the extracted source directory, with locally installed Node.js 24 LTS (no package download needed) and only on a trusted isolated machine:

```sh
node src/sandbox-demo.mjs --consent
```

See [sandbox demo](sandbox-demo.md) for what the flag approves, and [Persian quickstart](quickstart-fa.md) for additional local lab steps (its historical baseline/test count remain intentionally identified). Full regression: `npm test` with OpenSSL CLI installed, using disposable certificates. Do not expose HTTP or mTLS listeners through a network or proxy. Version 0.6 is a source laboratory candidate designation; package.json and API component version numbers are not changed.

## Verified results

Reconstructed all 54 candidate blobs in a disposable local directory using bounded batches from exact GitHub contents. Recomputed SHA-1 over each exact Git blob (`blob <length>\0<bytes>`) at staging, then again across the entire staged set before tests. Actual full `npm test`: **85/85 pass, zero failures and zero skips** (3.169s), Linux Node 24.24.0, disposable OpenSSL TLS fixtures. No dependency installations or GitHub Actions.

Actual standalone demo `node src/sandbox-demo.mjs --consent` exited successfully and returned:
```json
{"status":"passed","mode":"synthetic-local-lab","checks":["loopback_memory_hub","synthetic_enrollment","default_deny","grant_scoped_identity_read","out_of_scope_denied","model_grant_revoked","hub_device_revoked","audit_checkpoint_verified","listeners_closed"],"persistence":false,"remoteAccess":false}
```

Independent review found a concrete environment-proxy routing issue affecting the previously used fetch path. The correction uses direct loopback HTTP; regression with NODE_USE_ENV_PROXY enabled, HTTP/HTTPS proxy and empty NO_PROXY proved zero connections to the synthetic proxy, exactly one to the intended synthetic Hub, and no secret in output. The 85-test combined run includes this regression and existing read-only authorization/revocation tests.

## Limitations and remaining work

Laboratory-only, no native installer, Windows runtime/ACL/service acceptance, public distribution update, production PKI, real external model/equipment, live deployment, whole-system administration, remote command or arbitrary network access. Local loopback HTTP bearer is not proof of protection against a malicious process already on the same host; use a trusted isolated machine, disposable credentials and no external network exposure. Local denial-of-service/resource limits and bounded in-memory audit capacity remain a limitation; no durable independent audit anchor or production grant lifecycle acceptance. Signed staging is not install/OTA. Synthetic samples are not physical measurements. No production credentials, devices or customer data were used.
