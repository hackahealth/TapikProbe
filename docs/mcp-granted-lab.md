# Phase 0.5 — local grant-aware read-only MCP laboratory

This opt-in composition wires the earlier grant policy and audit buffer into the actual read-only HTTP MCP endpoint. It is not a production or remote-access application. The original static-token laboratory remains available and does **not** use these grants.

Trusted operator code only:

```js
import {createGrantedMcpLab} from '../src/mcp-granted-lab.mjs';

// selectedDeviceId and deviceToken come from the operator-selected existing
// Hub enrollment; never obtain them from model-supplied input.
const {server,operator}=createGrantedMcpLab({selectedDeviceId,deviceToken,hubPort});
server.listen(8788,'127.0.0.1');

// After independently displaying and obtaining explicit operator confirmation:
const {grant,secret}=await operator.issue({
  approved:true,deviceId:selectedDeviceId,modelLabel:'Local model',
  scopes:['device_status'],ttlMs:300000
});
// Deliver the secret through a local secure channel to the intended model only;
// never write it to logs. Model uses Bearer secret at http://127.0.0.1:8788/mcp.
operator.revoke(grant.grantId); // whenever owner revokes this grant
```

No grant exists by default. Issuance and revocation are in-process operator methods only, not HTTP routes. The model cannot issue, approve, extend or revoke grants. The service has a device-specific credential for fixed loopback GET /v1/device/self only, never an administrative token. Operator code is responsible for a real consent confirmation UI and secure local transport of the freshly issued model bearer; a bare Boolean from an untrusted caller is not approval.

Only the two known read-only tools are available. The catalog is grant-filtered, each tool has zero parameters, and the same exact device UUID is checked against every Hub reply. The gateway rechecks the grant following HTTP body receipt and again after the Hub call before disclosure. Actual Hub credential revocation prevents subsequent identity reads, and no response is returned if the grant is revoked during an in-flight read. Status online remains null (unknown). A Hub response is a snapshot, not an atomic guarantee against a concurrent Hub-side change after response generation.

Explicit 127.0.0.1 bind only, exact Host, ambiguous auth and proxy/origin headers rejected; do not expose via proxy or internet. Grant expiration and limits are inherited: maximum 5 minutes, 100 active grants, clear on restart/clock faults. Owner can revoke a grant or all grants for the selected device; closing endpoint invalidates grants. No cookie, CORS or public binding.

Only allowlisted categorical audit events are recorded (consent_check, authorization_check, inventory_read, identity_read, revocation; owner/model and accepted/denied/failed). Records never include identity/label, token, arguments or payload. Audit buffer has 1024 entries, no silent eviction. If audit cannot record, the endpoint fails closed without disclosing identity. Revocation still acts even when unavailable, with audited:false returned to operator. Authorized malformed requests may have authorization outcome but no tool result. The buffer is in-memory and hash-chain consistency is not durable, externally authenticated logging.

Actual Node 24.24.0 test: `node --test test/mcp-granted-lab.test.mjs test/mcp-readonly.test.mjs test/grant-policy.test.mjs test/audit-lab.test.mjs`: 25 passed, zero fail/skip. Includes synthetic real Hub enrollment and credential revoke, separate secret, scope denial, grant expiry, actual loopback delayed reply revoked in flight, 100 active grants, full audit capacity and bad audit clock. No live model or Windows acceptance, no production deployment or CI. No execution, OS/file/screen access, network probes, industrial control, or remote installation capability.
