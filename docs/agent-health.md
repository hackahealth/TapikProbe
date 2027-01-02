# Foreground Agent diagnostics

Read-only diagnostic command for an explicitly selected local lab Hub. It
runs once and exits. It does not enroll a new device, rotate tokens, use
admin credentials, discover other devices, modify host settings or write
diagnostic data to disk.

From a trusted PowerShell terminal or Linux shell in the project directory:

```text
node src/agent-health.mjs --check http://127.0.0.1:8787
```

The same literal-loopback endpoint and Node >=22.13 requirements apply as
the Agent launcher. No redirect, proxy, source discovery or other network
destination is allowed. Only GET /health is issued by the standalone CLI,
without credentials. Example output shape (values illustrative):

```json
{
  "mode": "foreground-local-lab",
  "runtime": { "node": "24.24.0", "sqlite": "ok" },
  "hub": "reachable",
  "enrollment": "not_checked",
  "process": { "uptimeSeconds": 0, "memoryMiB": 52 }
}
```

- Runtime: exact executing Node version and actual in-memory SQLite probe.
- Hub: reachable, unavailable, timeout, or unexpected_response. A reachable
  health endpoint is not authenticated enrollment or proof of field operation.
- Enrollment: standalone CLI has no existing credential and reports
  not_checked, not a proven failure or successful enrollment.
- Process uptime and resident memory describe **this diagnostic process**,
  not Hub service uptime, whole-host performance, or another running Agent.
- Exit codes: 0 runtime and health endpoint passed; 1 invalid invocation; 2
  runtime capability or Hub health check failed.

For an application already holding an explicitly authorized existing lab
Agent session in memory, call
`inspectAgentHealth({base,session})` from `src/agent-health.mjs`. Its
existing `self()` operation is used, not a fresh enrollment. The result
reports verified_existing_session or not_verified. The session's own prior
endpoint is not exposed by the Agent; the application must use a session
created for the same base if it wishes to associate the two observations.
No identity, label, token, raw payload, machine name, user ID, IP or other
host data is included. The existing Agent's fail-closed session behavior
is retained on a failed self check.

Five tests exercised the actual portable CLI and synthetic Hub on Node
24.24.0 Linux, including disconnected Hub, redirect denial, strict URL,
revoked session and payload redaction. Windows and PowerShell execution
remain unverified. No remote or production diagnostic capability claimed.
