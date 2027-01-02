# Server-side update catalog (offline lab)

`createUpdateCatalog({trustedScopes,devices,now})` is an in-process policy
primitive, not a Hub route, updater, download source, or installer. An owner
provisions the permitted publisher/platform/channel scopes and pins the
independently trusted Ed25519 public keys. Each verified enrolled device UUID
has an explicit platform and channel allowlist plus the owner's minimum known
installed sequence/version. This primitive does **not** authenticate callers:
the trusted caller must pass the already-authorized device ID separately from
the client request, verify enrollment on every use, and never expose the owner
methods. No client may choose its own identity or scope.

Owner `publish` supplies explicit scope, raw signed manifest and signature,
actual opaque bundle bytes and exact manifest/artifact SHA-256 approval. The
existing offline verifier validates signature, canonical bytes, scope, validity
and artifact size/hash. The catalog retains only immutable signed metadata and
hash, not artifact bytes or URLs. A newer release must increase both version
and sequence; no overwrite. At most 100 records are kept in memory.

`offerFor(authorizedDeviceId,{channel,installedVersion,installedSequence})`
returns a frozen metadata offer or null. Unknown/revoked device or paused catalog,
unapproved channel, older-than-owner-minimum install state, expired or revoked
release, incompatible platform, invalid clock and already-installed or newer
client state deny. There is intentionally no fallback to older offers or other
channels. Owner `revokeRelease`, `revokeDevice`, `setPaused` are local only.
A clock rollback holds offers until the local lab is recreated under trusted
policy. The offer is **not** authorization to install: independently verify
the original signature, exact bundle hash, current protected installed floor,
scope, validity and explicit owner approval on the client.

This test-only catalog is ephemeral; it has no durable high-water mark, policy
storage, authenticated remote transport, key rotation, signed compatibility
manifest, download, automatic installation or execution. No public/network
listener or production signing key is included. Tests use synthetic bytes and
disposable Ed25519 keys.
