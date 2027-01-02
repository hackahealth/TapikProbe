# Local read-only model grants — phase 0.4 policy primitive

**Not integrated into the MCP or Hub and not a production authorization system.** The in-process operator-controlled module has no network, filesystem, screen, command, equipment, or execution interface.

Use `createGrantPolicy()` from `src/grant-policy.mjs`.

- Default deny and no default or persistent grants. Trusted operator code must verify enrollment and explicitly confirm model label, one exact device UUID, permitted read-only tool(s) and expiry **outside the model's control**, before calling `issue({approved:true,deviceId,modelLabel,scopes,ttlMs})`. Never expose issue or revoke to a model or untrusted HTTP request.
- Only `list_devices` and `device_status` are permissible; no wildcard or implicit grants. A grant authorizes only the one named device. The label is audit metadata, not verified model identity.
- Issue returns immutable redacted grant metadata and a one-time display of a separate random 256-bit bearer secret. Store only in the intended local model's secret store, not logs. The policy retains a SHA-256 digest, never the clear secret.
- `authorize({secret,deviceId,tool})` returns Boolean, no data is fetched. Exact scoped tool/device and valid secret are required. The future service must use its *operator-bound trusted selected device* rather than arbitrary caller-provided identity, check device enrollment/revocation using the existing Hub, and enforce the decision on every read. Do not equate this policy check with current enrollment.
- `revoke(grantId)` and `revokeDevice(deviceId)` invalidate grants immediately in this instance. An operator must call these on grant revocation or device removal. Expiry is strict, maximum five minutes; clock rollback/invalid/throw clears all grants; process restart loses every grant. Capacity is 100 active grants. No persistent or cross-process synchronization.
- The policy cannot by itself prove a human approved anything; trusted caller integration and real operator confirmation/session handling remain necessary. Do not allow arbitrary user/model-supplied consent flags to cross this boundary.

Test: `node --test test/grant-policy.test.mjs`. Six focused tests passed on Node 24.24.0 via direct import and synthetic clock/tokens, including default deny/approval, per-tool/device scope, revocation, strict expiry, clock error/rollback, bounded capacity. No real accounts, remote access, online model, production MCP, deployment or CI tested.
