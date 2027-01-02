# Local lab audit chain

This is an isolated in-memory primitive, not an integrated or production audit
service. Call it only after the actual operation has completed its own
authorization checks. The audit event is supplied by the actor performing the
operation; a successful append does not prove that the claimed outcome happened.

```js
import {createAuditLog, verifyAudit} from './src/audit-lab.mjs';
const log = createAuditLog();
log.append({event:'consent_check', actor:'owner', outcome:'accepted'});
const snapshot = log.snapshot();
const anchor = log.checkpoint();
// For meaningful anchored validation, this checkpoint must be stored and
// retrieved independently in authenticated, protected storage.
const receipt = verifyAudit(snapshot, {checkpoint:anchor});
```

Events use only fixed enum values: enrollment, rotation, revocation,
inventory_read, identity_read, update_verify, modbus_sim_read, consent_check,
authorization_check. Actor categories: owner, device, model, system. Outcomes:
accepted, denied, failed. These are categories, not identities or privileges.
Unknown fields or values, accessors and arbitrary object prototypes are refused.
Never pass credential, label, name, address, URL, file, payload or content.
No metadata/exception/stack strings are included. Timestamps are epoch
milliseconds from a trusted local clock, nondecreasing; backwards or invalid
clock values fail rather than be silently rewritten.

Each immutable record has schema version 1, contiguous sequence from 1, numeric
timestamp, the three category fields, previous SHA-256 hash and its own
SHA-256 over a fixed ordered primitive JSON array prefixed by domain separator
`TapikProbe audit v1` plus NUL. Genesis previous hash is 64 zeros. Capacity is
1024 records; append at capacity fails explicitly, without silent eviction.
The snapshot is read-only and copies only references to frozen primitive values.
No files, SQL tables, system/network operations, upload, encryption or remote
control are implemented.

## Integrity limits

Hash chains alone cannot authenticate the writer, protect against an attacker
rewriting the whole chain, or detect deletion of a self-consistent suffix.
A freshly generated checkpoint from the same untrusted log is not independent
evidence. `verifyAudit(records)` reports only `self-consistent-only`.
Given an independently authenticated checkpoint (schema, sequence, hash),
verification requires exact final length by default and matching anchored
digest. With `allowAfterCheckpoint:true`, appended records are checked for
internal consistency but explicitly counted as unanchored; losing such a suffix
cannot be detected from the old checkpoint. Do not equate either result with
true event authorization or tamper prevention.

Future integration needs separately trusted signed/append-only checkpoints,
durable storage and transactions with actual operation outcomes, a per-log
identity and monotonic checkpoint authority, retention/rotation with anchored
continuity, crash/recovery, clock policy, privacy review, and explicit handling
of audit-capacity exhaustion and unavailable storage. Never silently omit or
truncate audit records. This module is deliberately not wired into Hub/MCP
runtime in Phase 0.4. No production acceptance or deployment.

Tests: `node --test test/audit-lab.test.mjs` (Node 24.24.0 verification).
