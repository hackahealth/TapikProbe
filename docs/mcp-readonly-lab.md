# TapikProbe local read-only MCP laboratory (0.3.0-lab)

This standalone adapter exposes **only one operator-selected enrolled device**, never global inventory. It does not collect system, network or screen information and cannot dispatch commands. It is not a remote access service. A missing heartbeat facility means `online: null` (unknown) for all records.

Prerequisites: the existing Hub running on loopback, a device enrolled with an administrator-issued invitation, and a distinct random MCP bearer secret. Create the secrets independently (32 random bytes, base64url). Supply the selected **device credential**, not a Hub administrative credential, to the adapter's process environment using your local secret manager. Do not copy that credential into the AI client's configuration.

Run `node src/mcp-readonly.mjs` with these process environment settings:

- `TAPIKPROBE_DEVICE_TOKEN`: selected enrolled device's credential, service-owned only.
- `TAPIKPROBE_MCP_TOKEN`: distinct secret used by the local MCP client.
- `TAPIKPROBE_PORT`: existing Hub loopback port (default 8787).
- `TAPIKPROBE_MCP_PORT`: adapter loopback port (default 8788).

Client: Streamable HTTP, URL `http://127.0.0.1:8788/mcp`, Authorization bearer **MCP** secret only. JSON POST responses; no SSE, session storage, CORS or public binding. `initialize`, `ping`, `tools/list`, and `tools/call` supported with 2025-03-26/2025-06-18 negotiation. Initialization notifications receive 202. Browser Origin headers and mismatched Host are rejected; do not proxy this adapter to the internet.

Tools are `list_devices({})` (at most one identity) and `device_status({})` (enrollment identity, registration state and unknown online state). No ID or URL argument. Every call re-reads `/v1/device/self` via a fixed loopback GET; revocation immediately denies access. All outputs are projected onto the documented identity fields, never credentials. Rotate the device token through the existing Hub workflow and restart the adapter with the replacement. To disable MCP, stop the adapter or change the MCP secret and restart. No remote execution or network probing.

Test: `node --test test/mcp-readonly.test.mjs`. Actual synthetic HTTP/SQLite Hub enrollment tests cover authorization, isolation, revocation and no write interface. This is a local laboratory, not production-approved; independent security review and a real MCP client compatibility test remain open. No Windows, cloud model, remote host or production deployment acceptance has been performed.
