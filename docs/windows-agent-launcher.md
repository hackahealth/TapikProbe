# Foreground launcher on Windows (portable lab preview)

Use a trusted, ordinary user PowerShell terminal in the TapikProbe checkout.
No Administrator access, service installation, scheduled task, startup
registration or background Agent is needed. This is a same-computer
loopback test only. The existing Hub must already be running on 127.0.0.1
and an authorized operator must have issued a one-time invitation.

## Preflight

```powershell
node .\src\agent-launcher.mjs --check http://127.0.0.1:8787
```

Requires stable Node >=22.13 and checks the actual built-in SQLite capability
using an in-memory database. It cannot reach a remote host and does not
contact the Hub during preflight. It makes no system or disk changes.
The output identifies the version, literal endpoint and foreground lab mode.

## Explicitly approved foreground session

After the preflight succeeds, paste this whole block in a trusted local
PowerShell terminal. Use only a synthetic lab invitation, and do not use
terminal recording, transcription or shared sessions. It asks for consent
before prompting for the invitation; the secret itself is not part of the
shell command or arguments.

```powershell
$base = 'http://127.0.0.1:8787'
node .\src\agent-launcher.mjs --check $base
if ($LASTEXITCODE -eq 0 -and (Read-Host 'Local lab enrollment only. Type YES to approve') -ceq 'YES') {
    $secret = Read-Host 'One-time invitation' -AsSecureString
    $ptr = [IntPtr]::Zero
    try {
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
        @([Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr), 'self', 'quit') |
            node .\src\agent-launcher.mjs --consent $base
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Session failed; do not retry an uncertain enrollment.' }
    } finally {
        if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
        $secret.Dispose()
    }
}
```

The invitation is briefly present as plaintext in process memory for the
private stdin pipe; this is not a guarantee of byte-level memory erasure.
The existing Agent consumes stdin and never prints credentials. The example
enrolls, reads self identity and exits; optional explicit `rotate` before
`quit` exercises token rotation but has no reason to run by default.
No automatic retry, remote command or arbitrary network capability exists.
Exiting discards the Agent's session but does not revoke the Hub registry
entry. The Hub operator should remove an abandoned entry via the authorized
admin API.

## Test evidence

The portable Node launcher and real synthetic loopback Hub were exercised
locally under Node 24.24.0 on Linux: version/URL rejection, real in-memory
SQLite preflight, missing-consent rejection, and the foreground subprocess
enrollment/self/rotate/quit lifecycle. The commands shown above have **not**
been executed on Windows/PowerShell in this environment. Windows acceptance
remains open; no production readiness claimed.
