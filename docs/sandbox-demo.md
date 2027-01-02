# TapikProbe v0.6 foreground sandbox demonstration

A one-command self-contained demonstration for evaluation. This is **not** an installer, persistent server, production release, external model connector or remote administration program.

From an extracted source checkout, install Node.js 24 LTS from the official Node.js distribution if you have no compatible runtime. No npm dependencies need downloading. Then explicitly approve the synthetic lab:

```sh
node src/sandbox-demo.mjs --consent
```

The `--consent` flag approves running only a synthetic temporary experiment on this computer: two fake device identities, a disposable administrator credential, enrollment invitations and a disposable scoped grant, with the Hub and MCP endpoints bound to randomly assigned 127.0.0.1 ports. It does not authorize access to any real device or user data.

Expected JSON contains `status:"passed"`, `mode:"synthetic-local-lab"`, nine named check results, `persistence:false`, and `remoteAccess:false`. No raw credential, device ID, user data or local machine inventory is printed. The demo itself exercises the HTTP MCP initialization, selected read-only identity, default denial, out-of-scope denial, model revocation, actual Hub enrollment revocation and allowlisted audit checkpoint. It then closes both listeners and exits naturally. The credentials, identity state and audit records exist solely in the terminated process, no files or configuration are written. No background service, firewall changes, equipment access, screen or OS access, network discovery or update installation.

Without exact consent flag the CLI exits 2 without starting services. On failure it emits a generic redacted message and exits nonzero; Ctrl+C/SIGTERM abort the foreground demonstration and run cleanup; immediate process kill is not graceful. Do not separately expose or proxy the Hub/MCP endpoints, which are used here only by the built-in local demonstration client.

Verification: Linux Node 24.24.0, exact base source Git blobs validated and final CLI run gave all nine checks. `node --test test/sandbox-demo.test.mjs`: 4 passed, 0 failed/skipped. Includes launching the real CLI, missing/extra consent refusal, successful natural exit and redacted stdout, pre-aborted run, and two independent in-process runs. Windows/real model/remote acceptance not performed; no production deployment or Actions.
