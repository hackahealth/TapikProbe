# Offline update staging lab (Phase 0.5)

This module stages exactly one authenticated, opaque bundle envelope inside a fresh
authorized temporary lab directory. It does not fetch, extract, execute,
replace an installed file, restart services, install, or change rollback state.
It is intentionally not exposed through Hub, MCP, or a remote updater.

## Procedure

1. A local operator creates a fresh POSIX 0700 directory directly under the
   canonical OS temporary root, using a local filesystem with hard links and
   fsync. The directory must be owned by the current UID. Symlinks and
   noncanonical paths are refused. Windows is explicitly unsupported.
2. Use `previewStage({manifestBytes,signature,bundleBytes,policy})`.
   It validates the existing detached Ed25519 signature, trusted external
   policy, release sequence, strict version, scope, validity and exact
   bundle digest. Its frozen request says `approval-required`.
3. The trusted local operator reviews the request and its exact manifest and
   bundle SHA-256 values, then deliberately passes
   `{confirmed:true,manifestSha256:request.manifestSha256,bundleSha256:request.bundleSha256}`
   as `approval` to `stageUpdate({...input,directory,approval})`.
   The approval object is a local API gate, not independent proof of human
   presence or authorization: a future UI must authenticate the operator and
   bind consent to the displayed request. Never construct it automatically
   from untrusted input.
4. Save the frozen `staged-only` receipt in independent trusted storage and
   call `reverifyStage({directory,receipt,policy})` with the current
   protected rollback floor and trusted clock. It rereads bounded bytes,
   validates receipt, and rechecks the original update signature and policy.
   It still cannot install or execute anything.

A fixed binary envelope consists of the eight ASCII magic bytes TPSTG001,
big-endian 32-bit manifest length, 64-byte detached signature, exact canonical
manifest, and exact original bundle bytes. No file names or URLs come from
the update. The new random temporary file is opened exclusive/no-follow 0600,
written and synced, then published under a fixed name by hard link without
replacing any destination. Temp alias is removed and directory synced.
The staged file must remain regular, private, owner-matched and single-link.
Only one staged envelope fits each directory; manifest max 4 KiB, bundle
max 128 MiB, signature 64 bytes. Input copies and bounded envelope reads may
require several times the bundle size in process memory.

File/parent metadata and no-follow checks protect this narrow lab flow from
static path traversal, links, permissive permissions and accidental overwrite.
This is not protection against a malicious same-UID process, privileged user,
hostile filesystem, custom temporary root, or malicious JavaScript objects.
Use a trusted local filesystem/account and isolated fresh directory; never
share it or permit untrusted writes. A crash or error after hard-link
publication may leave an envelope without a returned receipt (or an extra
temporary link). Never assume it was safely staged: inspect in isolation and
start fresh after owner-approved cleanup. Never use a receipt sourced solely
from the staged file or the untrusted update feed. Re-verification is a fresh
snapshot, not a future-use guarantee.

Future work: controlled durable staging and cleanup, exclusive update lock,
protected monotonic anti-rollback state, crash-recovery journals, root/clock
hardening, signed compatibility and dependency checks, Windows ACL and
reparse-point safety, package content analysis, authenticated operator approval,
approved rollback/health check and real platform/reboot acceptance. No runtime
or production acceptance claims. Tests use synthetic bytes and ephemeral test
keys only; `node --test test/update-stage-lab.test.mjs` (9 Linux passes on
Node 24.24.0, POSIX-only tests skipped on unsupported Windows).
