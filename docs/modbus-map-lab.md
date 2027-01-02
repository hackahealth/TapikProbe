# Synthetic read-only Modbus map lab

Phase 0.5 adds an isolated, foreground-only typed sampling adapter over the fixed synthetic Modbus simulator. **No real industrial device, network target, discovery, network service exposure, persistent polling or write function.**

```js
import { sampleLabMap } from './src/modbus-map-lab.mjs';
const result = await sampleLabMap([
  {id:'voltage',unitId:1,functionCode:3,address:0,type:'u16',scale:0.1,unit:'V'},
  {id:'zero',unitId:1,functionCode:4,address:2,type:'i16',scale:1,unit:'raw'}
], {iterations:3,intervalMs:100});
console.log(result); // synthetic training data only
```

- 1–8 fields with unique lowercase identifiers, unit ID fixed at 1, FC03/04 only, zero-based addresses 0–15 wholly including 1/2-word width.
- Types: u16/i16 and big-endian u32be/i32be. Scale finite, absolute 0.000001–1000000; allowed units raw,V,A,W,kW,Hz,degC,%.
- 1–5 foreground samples; minimum 100ms pause after each prior sample, maximum pause 1000ms. Read each required fixed table once per iteration; sampling is sequential, not a simultaneous device measurement. The simulator is closed in finally; no retries, network endpoint argument, background worker, or live data.
- Immutable sample index, UTC capture-completion timestamp, raw integer, scaled value and per-reading provenance (synthetic source, unit ID, function code, address, type, scale, raw registers). Zero stays zero.
- Run `node --test test/modbus-map-lab.test.mjs`; includes actual loopback fixture reads, typed values, bounds, no writes, schema and interval validation. No real equipment, Windows, operational or physical calibration acceptance.
