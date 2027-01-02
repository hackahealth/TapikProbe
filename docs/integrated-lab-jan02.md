# TapikProbe integrated laboratory — 2027-01-02

This branch is the combined local laboratory, not production release or deployment. The five independent development branches are integrated without alteration of their source/test blobs.

| Module | Laboratory function | Evidence |
|---|---|---|
| Hub + persistent registry | Loopback HTTP enrollment/revocation/rotation, SQLite permissions and strict binding | 70bb740af84eb46c42ea7e3bc1462fe7d92762ed |
| Local MCP | Two read-only tools for a single selected enrolled device, independent model bearer | 23de5223bbd87d02d97f524c2e1dab9dfda48ed8 |
| Foreground agent | Explicit consent, enrollment and self-identity/rotation; no persistent service | 54e8a5564f6d66d6261372597da28a5fff0e5b3a |
| Modbus TCP | Fixed synthetic register maps; read-only loopback server and constrained client | 1b9cf44655c256bea777d7b80b6ecd2a6b718c96 |
| Update verification | Offline signed manifest and bundle verification only, never installation | a89851049d894dc7bbc3e96420f658720e6dde00 |

Run Node 24 (or compatible Node 22.13+ runtime with SQLite):

```
npm test
```

Actual combined regression in a fresh temporary isolated directory on Linux Node 24.24.0: 37 tests passed, zero failures or skips. Verified SHA-1 Git blob identity of all 13 code, test and package files before test execution. Test harness used only temporary synthetic state, loopback TCP/HTTP, disposable signing keys and foreground CLI. No production host, actual equipment or network outside loopback was accessed. No GitHub Actions run.

See [MCP](mcp-readonly-lab.md), [foreground agent](agent-lab.md), [Modbus laboratory](modbus-lab.md), [update verifier](update-verifier.md) for precise limitations and launch instructions. MCP reports unknown live status explicitly; no remote command, network discovery, arbitrary filesystem, screen capture, industrial writes or OTA installation exists. The local prototype must not be exposed or proxied remotely. Windows acceptance, real model-client interoperability, independent security review, production certificates, consent and final release gates remain open.
