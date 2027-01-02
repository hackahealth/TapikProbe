# One-time owner opt-in for automatic VERIFIED STAGING

Local lab only. Automatic staging is disabled by default. This is not a
server-driven installer, remote command path, update polling agent, artifact
fetcher, package executor, or a mechanism to change installed files. It
creates only a local opaque staged envelope using the existing authenticated
update verification and isolated POSIX staging modules.

The local process is split into **owner** and **candidate** interfaces:
`createAutoStageController({trustPolicy})` creates an initially disabled
controller. `controller.owner.optIn(grant)` must be called once after
authenticating the actual device owner and obtaining explicit approval of the
displayed policy. Do not expose owner methods (or trust policy/clock setup)
through the server, MCP, remote model, or updater feed. The boolean
`ownerConfirmed:true` is a local API gate, not evidence of actual human
presence. The surrounding UI/authorization boundary is not implemented.

The independently provisioned trust policy must contain exactly publisher,
component, channel, platform, Ed25519 publicKey, keyFingerprint, installedVersion
and installedSequence. The grant contains exactly:

- ownerConfirmed: true
- publisher, component, channel, platform and keyFingerprint: exact matches
  to local pinned trust, never source them from incoming artifact bytes
- minVersion and maxVersion: inclusive strict numeric release boundaries,
  both above the installed version at opt-in
- minSequence and maxSequence: inclusive safe-integer release sequence bounds,
  both above the installed release sequence at opt-in
- expiresAt: trusted Unix seconds UTC, after opt-in and at most 30 days ahead
- windowStart and windowEnd: trusted Unix seconds UTC, starts no earlier than
  opt-in and ends no later than expiration; duration >0 and <=7 days

The trusted local client passes only manifestBytes, signature, bundleBytes and
a fresh local-authorized temporary directory to `controller.autoStage`.
It verifies the exact signed artifact under the current monotonic in-memory
floor and local pinned scope; checks grant and maintenance window; constructs
an exact digest-bound staging approval **under that existing owner grant**,
not from network input; stages without replacing any existing path; and
re-reads the bytes with current signature, scope, time, rollback and receipt
checks. There is no fresh confirmation dialog for each candidate inside
the permitted range and active window. On success the frozen response is
`auto-staged-only` with a `staged-only` receipt and advanced release floor.
It does not mean installed, executed, healthy, or deployed.

Pause prevents staging; local owner can resume while the original grant is
unexpired. Revoke is terminal for the controller. An expired window is
terminal; expiration is evaluated on use/resume rather than by a background
timer. Clock rollback fails closed. Ambiguous filesystem errors block the
controller and no automatic retry occurs. A restart returns disabled;
the temporary in-memory floor and grant do not survive restart. Do not
reuse a stale floor from an untrusted source or automatically reenroll.
A future persistent version must protect both the monotonic release floor
and owner authorization across restarts, maintain revocation/expiry,
record receipts and ambiguous operations in a durable journal, and use an
exclusive local update lock. No secrets or artifact payloads are logged.

The controller relies on trusted local code and an independently trusted
clock, public key/publisher, approval UI, directory selection, and policy;
it does not defend against an already compromised local UID or privileged
process. Do not equate server discovery or a push notice with permission
to update. No device management or remote command is added.

Production rollout remains a separate future stage: immutable artifact
retrieval over authenticated transport, protected device policy and owner
revocation, rollback/recovery, signed compatibility/dependencies, platform
package validation, Windows ACL/reparse-point checks and actual Windows
service/reboot acceptance. No automatic installation or execution is
included. Tests use synthetic non-executable bytes and ephemeral test keys:
`node --test test/auto-update-policy-lab.test.mjs` (9/9 Node 24.24.0 Linux
passes; POSIX staging tests skip unsupported Windows).
