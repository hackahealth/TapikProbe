# TapikProbe offline update verification (lab primitive)

This is not an updater, installer, remote administration tool, or authorization
to start an update. It verifies already available bytes without IO or side
effects. No network endpoint, download, extraction, command, persistence or
production signer is included.

## Manifest wire contract

A detached raw 64-byte Ed25519 signature covers the ASCII domain prefix
`TapikProbe update manifest v1` followed by a NUL byte, then the exact UTF-8
canonical manifest bytes. Use `canonicalManifest` for the canonical bytes;
field order is fixed by that function, no whitespace/newlines allowed.
JSON duplicate keys/unknown keys/noncanonical representations are rejected.

| Field | Meaning |
|---|---|
| schema | integer 1 |
| publisher | pinned lower-case ASCII publisher identifier |
| component | hub or agent |
| channel | stable or beta |
| platform | win32-x64, linux-x64, linux-arm64 |
| version | strict three-component numeric release, no pre-release/build suffix |
| sequence | increasing positive safe integer |
| issuedAt, expiresAt | Unix seconds UTC, window at most 30 days, `issuedAt <= now < expiresAt` |
| size | exact bundle byte length (1..128 MiB) |
| sha256 | lowercase SHA-256 digest of exact bundle bytes |

The caller supplies separately trusted local policy: publisher, component,
channel, platform, installedVersion, installedSequence, Ed25519 public key
(SPKI PEM or public KeyObject), and its lowercase SHA-256 SPKI DER fingerprint.
These values must be provisioned independently of the untrusted update feed;
do not accept them from the manifest or bundle. A trusted clock is necessary.
Never ship a private signing key in packages.

`verifyUpdate({manifestBytes,signature,bundleBytes,policy})` accepts bounded
Buffers, verifies signature before parsing and then checks exact canonical
encoding, scope, validity interval, strictly increasing release sequence
**and** version and exact artifact size/hash. The frozen receipt says
`verified-only`, not approved, installed, or healthy. No file path or URL
is accepted. No errors print keys or bytes.

Future integration must persist a protected monotonic release floor separately
from installed state, use an exclusive update lock, stage immutable bytes
and reverify at time of use (a receipt alone does not bind mutable bytes).
Protect against clock rollback and stale state restoration. Add approved key
rotation/recovery, signed compatibility and dependency requirements, owner
approval, package safety verification, atomic staging/rollback, and test
Windows service/reboot behavior before actual installation. Explicit recovery
must not silently lower the anti-rollback floor. Keep the TSLS update gates
independent from device enrollment credentials. No operational readiness claim.

Tests: `node --test test/update-verify.test.mjs` (Node 22.13+ required by
project; tests verified with Node 24.24.0 using synthetic bytes and ephemeral
test-only keys).
