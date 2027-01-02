# Foreground Agent — local lab only

The Agent prototype runs explicitly in the foreground on the same machine as
the existing loopback Hub. It does **not** connect to remote machines, discover
LAN devices, access files or screens, execute commands, install services,
persist credentials, start automatically, or run unattended.

## Run

Node >=22.13 is required. Start the existing Hub bound to 127.0.0.1 with an
operator-generated admin token. The authorized operator creates a one-time
invitation using the existing invitation API. The Agent requires explicit
`--consent` and a literal `http://127.0.0.1:PORT` address, and rejects TTY
input to avoid visible secret entry.

Invoke `node src/agent-lab.mjs --consent http://127.0.0.1:8787` with private
standard input supplied by the operator's trusted local credential input.
The first line must be the one-time invitation. Subsequent lines may be
`self`, `rotate` or `quit`. The output contains only event names and the
server-provided device ID, label and enrollment time. Never put invitations
or device credentials in command-line arguments, logs, source control or
shared shell history. Use synthetic invitations during lab tests.

The Agent keeps the device token only in process memory; rotating it
replaces the old token immediately after a validated response. The token is
not printed or written to disk. Any failed/uncertain authenticated operation
ends the in-memory session. Do not retry an uncertain enrollment or rotation
automatically; the Hub operator can inspect inventory and revoke the orphan
record before issuing a new invitation. Exiting forgets the in-memory token;
the operator must revoke the registry entry through the existing admin API
if it should no longer remain enrolled. No automatic re-enrollment occurs.

`node --test test/agent-lab.test.mjs` launches a synthetic in-memory Hub,
verifies consent, literal loopback URL restrictions, one-time enrollment,
authenticated identity and rotation, concurrent guard, revocation,
redirect denial and actual foreground CLI process. This is not a Windows
service, remote-management product, or production-ready transport.
