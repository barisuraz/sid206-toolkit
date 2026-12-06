`EMBEDDED RE · SIEMENS SID206 · MPC561 POWERPC · UDS / HS-CAN`

# Overclocking my car: reverse-engineering a Ford PowerPC ECU from 130 to 183 HP

*By Baris Uraz · Updated 6 December 2026 · ~6 min read*

The aftermarket binary running inside my 300,000 km daily driver behaved like a sloppy rootkit: **57 safety fault monitors silently blinded upstream of the DTC table**, CAN torque telemetry spoofed **~10% low** to the automatic gearbox controller, thermal guardrails gutted, and the turbo driven blind past a `4.75 V` sensor ceiling **82% of the time**. Stranger still, whoever patched it forgot a second limiter table, so all that blind boost barely beat stock.

The target is a 2011 Ford Mondeo Mk4.5 estate (`2.0 TDCi`, 130 PS factory, Aisin `TF-80SC` 6-speed automatic). I bought it believing the injectors were healthy and the ECU ran stock firmware aside from a previous owner's physical DPF and EGR delete. It pulled fine on the road, until bench testing forced replacing all four injectors and a raw UDS `$19 02` query exposed a `P0089` fuel-pressure fault that never lit the MIL (check-engine light). I acquired a matching `2 MiB` stock binary, reversed the PowerPC application and Ford's bootloader on a Mac, extracted my live calibration without opening the case, restored every gutted monitor, and wrote a clean-room tune hitting `180–183 PS` (`375–385 Nm`) on **300–400 mbar less boost**.

**Key findings at a glance:**
- **57 unmuted:** Upstream debounce kills blinding rail, injector & CPU checks
- **82% → 5%:** WOT samples pegged blind past the 2,500 mbar sensor clamp
- **130 → 183 PS:** Verified flywheel output (`375–385 Nm`, zero smoke)
- **118 → 0:** Rail collapses `>100 bar` caught & fixed via SRAM telemetry

![2011 Ford Mondeo Mk4.5 2.0 TDCi estate](./assets/mondeo-estate.jpg)

---

## 1. Target acquisition, weak crypto, and Living-off-the-Land flash exfiltration

Cracking open a 15-year-old sealed aluminum ECU for BDM (background debug mode) probing risks flexing and fracturing the PCB, so I started offline with a matching `2 MiB` stock `.FLS` image (`8G91-12K532-AC`) for the **32-bit big-endian `MPC561/MPC562` PowerPC** target. (Never flash a donor `.EPR` EEPROM; that stores vehicle-specific PATS immobilizer keys, VIN, and injector trims.) Static disassembly mapped four memory regions: `256 KiB` Bootloader, `256 KiB` Calibration at `0x040000`, `1.3 MiB` Application, and `32 KiB` internal SRAM. It verified the `CRC-32/MPEG-2` block checksums bit-for-bit and uncovered a continuous **runtime integrity check (`Cks2`, caller `0x562E0C`)** hashing `0x040240–0x040544` while driving. Modifying those bytes faults the ECU even when the static header CVN (Calibration Verification Number) is valid.

Programming mode (`10 02`) and extended RAM reads (`10 03` Level `0x03`) sit behind UDS `$27 SecurityAccess`, implemented as a 24-bit Galois LFSR over `[seed(3), secret(5)]`. Public Ford keygen scripts fail here because the firmware loads the 5-byte secret in reverse byte order. Because shifting over `GF(2)` is linear, sniffing a single valid CAN challenge-response pair recovers the 5-byte secret in milliseconds. Authenticating Level `0x03` unlocked `$23 ReadMemoryByAddress`, only for its boundary whitelist (`0x1A565C`) to reject every flash address with `NRC 0x31` and expose just two internal SRAM windows. That blocked the obvious flash-read path, but gave me an unauthenticated-looking fast road telemetry primitive once unlocked.

Writing custom PowerPC shellcode to dump flash over RAM risked bricking a daily driver. Instead, I went pure **living-off-the-land**: I unpacked Ford's own Secondary Bootloader referenced inside Boot (`6G91-14C273-DH.vbf` at `0x004290`) and disassembled the `32 KiB` RAM payload. Ford's unmodified SBL natively implements **UDS `$35 RequestUpload`** (flash read) right alongside **`$34 RequestDownload`** (flash write). Static call-graph reachability proved `flash_erase` (`0x007FCA84`) and `flash_write` (`0x007FC920`) are unreachable from the `$35` dispatch path. With that safety invariant confirmed, a Python script on macOS over a Tactrix OpenPort 2.0 J2534 cable exfiltrated my car's entire `256 KiB` calibration in **~35 seconds** with CRC-16 verification. (Full RE notes in [firmware-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sid206-firmware-re.md) and [sbl-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sbl-6g91-14c273-dh-re.md).)

```text
1. App -> Boot  : 10 02 (engine-off check @ 0x005A52D4 -> jumps to Bootloader)
2. Unlock Boot  : 27 01 -> 27 02 <key> (Boot 5-byte secret @ 0x022231, reversed bytes)
3. Load SBL     : Upload 3 official VBF SRAM segments via 34 -> 36 -> 37 (CRC-16 verified)
4. Start SBL    : 31 01 03 01 00 7F E2 54 -> confirm heartbeat 22 D1 00 -> 62 D1 00 02
5. Read ($35)   : 35 00 44 00 84 00 00 00 04 00 00 -> 1,041 × 252 B chunks (~35 s) -> 37 CRC-16
6. Write ($34)  : Offline Cks2/CVN check -> 31 01 FF 00 erase -> 34/36/37 + FF 01 CRC-16 -> 11 01 reset
```

---

## 2. Binary diffing and 100% byte attribution (8,398 bytes)

Binary diffing my car's `256 KiB` flash against factory stock proved it was nowhere near stock aside from emissions hardware deletes. Using `4,784` disassembled PowerPC cross-references, `sid206 audit` attributed all **8,398 modified bytes** with zero bytes left unexplained:

![All 8,398 modified bytes attributed to calibration tables or firmware patches](./assets/audit-breakdown.png)

**Upstream evasion (57 silent fault kills):** Fault handler `0x50A9AC` executes in two stages. Before touching the 279-entry DTC definition table (`0x04ABC4`), it reads a debounce matrix (`0x048E84–0x049086`) for step increment `r5`. Zeroing `r5` short-circuits fault accumulation upstream so standard diagnostic and DTC-editing tools report everything as 100% stock while the monitor is dead. Out of `86` disabled paths, only `29` appeared in the DTC table; **57 were silently blinded in the debounce layer**, including low rail pressure (`P0087`, explaining why pressure loss only surfaced as a non-MIL `P0089`), all four piezo injectors, accelerator pedals, cooling fan, A/C pressure (hit by a sloppy `P14xx` wildcard wipe), `12` ABS/gearbox/crash CAN codes, and CPU internal self-test `P0606`.

**CAN torque spoofing, stripped guardrails, and an overlooked limiter:** Instead of scaling real torque limiters cleanly, the author inflated 20 Torque-to-IQ conversion tables (`2,827` B) by `+8–10%` above `200 Nm`. The engine injected extra fuel while spoofing reported torque ~10% low over CAN to the Aisin automatic gearbox and upsetting warm idle. The patch also zeroed coolant overheat protection (`0x0790E2`), flattened thermal and altitude derates to `450 Nm`, flattened limp-home to `300 Nm`, pushed boost limiters to `2,670 mbar` even at `100 °C` intake air, corrupted an `NTC` temperature lookup from `115 °C` to `205 °C`, and left **Smoke Limiter #2 (`0x069A62`) 100% stock** (`54.0 mg` at 4,000 RPM) while opening Smoke #1 to `64.7 mg`.

The car arrived with its DPF and EGR physically removed by a previous owner, and this repository intentionally ships zero emissions-delete tools or calibration builders. Before touching performance tables, I flashed a clean-room stock baseline back, kept only the switches matching physical hardware on the vehicle (trivial to revert if refitted), re-enabled all 57 blinded monitors, and immediately watched warm idle settle to a clean `5.2 RPM` std dev. ([Full forensic breakdown](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/tune-audit-case-study.md).)

---

## 3. Dynamic instrumentation: four bugs invisible to static RE

Standard 5–10 Hz OBD PID polling misses transient rail collapse, VNT (variable-nozzle turbo) vane hunt, and clutch slip during shifts. Repurposing the whitelisted `$23` SRAM read primitive alongside synchronized `TF-80SC` gearbox telemetry across eight flash revisions exposed four runtime behaviors static disassembly never reveals on its own.

![Live $23 SRAM telemetry caught 118 rail collapses >80 bar before dialing fuel inside physical pump flow](./assets/rail-ceiling-v2-vs-v21.png)

**1. Hardware supply saturation (`v2` vs `v2.1`):** Requesting `75–79 mg/stroke` at `1,600 bar` in an early test build (`v2`) outran what the 300,000 km high-pressure fuel pump could sustain in the midrange. Rail pressure dropped more than `80 bar` below target `118` times, collapsing as low as `-195 bar` near `2,900 RPM`. Backing peak demand down to `70.5–72 mg/stroke` (`v2.1`) cut `>80 bar` collapses from `118` to `1` (and `0` over `100 bar`), raising measured output at `2,875 RPM` from `103.5` to `125.6 PS`.

> **Asking for less fuel yielded +22 PS more power:** When rail pressure collapses, injector pulse width stretches past optimal combustion phasing. Trimming peak fuel demand by ~6 mg/stroke kept rail pressure pinned to target and unlocked +22.1 PS at 2,875 RPM.

![Control flow in automatic Drive bypasses standard pedal maps for 0x07873E](./assets/auto-pedal-0x07873e.png)

**2. Dead-code trap in automatic Drive (`0x5CF024 → 0x07873E` and twin `0x0485B4`):** Patching all six standard Driver's Wish pedal maps (`0x051AE0–0x0524E0`) was a complete no-op at half throttle. Tracing `0x5CF024` in assembly showed why: when the selector is in Drive, control flow bypasses all six standard tables and reads a separate `16×16` pedal-vs-speed lookup at `0x07873E` (which also imposes a `25–32%` power taper above `180 km/h`). Later, cross-referencing `0x5CEE88` caught a matching 1D curve at `0x0485B4` used as the denominator for the PCM-to-TCM load ratio above `160 km/h`. Patching both together fixed throttle response and high-speed downshifts.

**3. Sensor-clamp blind spot in the boost PID loop:** In stock SID206 firmware, the MAP (manifold absolute pressure) ADC linearization table clamps flat at `4.751 V = 2,500.0 mbar`. On `v23.1`, targeting `2,460 mbar` while keeping VNT vanes too closed drove `29.1%` of full-throttle frames into that `2,500 mbar` ceiling, pinning VNT duty down near `1.9%` and choking top-end flow. Lowering target boost to `2,430–2,440 mbar` and pre-opening the high-RPM VNT feedforward floor (`-9%` to `-29%`, `8%` floor) cut sensor ceiling hits 6× (down to `5.0%`), damped boost oscillation, and lifted `4,000–4,250 RPM` median power from `157.3` to `162.4 PS` purely by reducing exhaust backpressure.

> **The 2,500 mbar sensor-clamp blind spot:** If your boost target is 2,500 mbar and transient pressure spikes to 2,650 mbar, the clamped ADC still feeds 2,500 mbar into the PID loop. Error reads 0 mbar, so the ECU assumes boost is on target and never opens the turbo vanes to bleed the spike.

**4. Hidden additive fueling path (`0x5C6CFC`):** Early `v2.1` pulls still threw black smoke on tip-in, and logs showed injected fuel reaching `76.1 mg` even with Smoke #1 capped at `71.5 mg`. Reversing the smoke limiter routine (`0x5C6CFC`) explained the discrepancy: firmware adds an altitude-indexed smoke offset map (`0x069C42`, adding `+0.7–1.3 mg` at Ankara's ~850 m altitude) plus Pilot A pre-injection below `3,750 RPM`. Reverting `1,500–2,000 RPM` spool smoke cells to 100% stock killed tip-in haze; pairing Smoke #1 and Smoke #2 in lockstep at a clean `16.5–16.9:1` air-fuel ratio with warm full-load SOI (start of injection, `+1.0°` to `+2.5°`) and warm eco-cruise SOI (`+0.4°` to `+1.5°` at `1,500–2,500 RPM`, coolant `>= 77 °C`) eliminated visible smoke while holding rail pressure within `+0.8 bar` of target under Ford's untouched `1,650 bar` ceiling.

---

## 4. Telemetry forensics: old remap vs. stock vs. clean-room tune

Replaying early October sea-level logs captured under the inherited shop tune against Istanbul sea-level telemetry (`1,022–1,023 mbar` baro, clean pulls to `189 km/h`) surfaced the cleanest plot twist of the project. The old remap made **25–35 PS less power** than our clean-room calibration while pushing the turbo far beyond sensor visibility.

![Old shop remap vs final Stage 1 boost tracking and output](./assets/blind-overboost-vs-final.png)

Because the previous patch raised boost ceilings to `2,670 mbar`, left VNT stock, and muted `P003A`, `P2566`, `P0048`, and `P0108`, mass airflow surged to `161.1 g/s` median (`166.2 g/s` peak, implying **~2.7–2.8 bar** real boost) with the MAP sensor pinned flat for `82.2%` of full throttle and rail spiking to `1,728–1,800 bar`. Yet because Smoke Limiter #2 stayed stock at `54.0 mg`, real output stalled at `~145–157 PS`. Our clean-room Stage 1 (`v23.2` logged at sea level, refined to `v23.3_final` with a final midrange torque and VNT trim, `0 / 6,819` unaccounted bytes) runs **300–400 mbar less real boost** (`131.5 g/s` MAF) and delivers **180–183 PS** (`375–385 Nm`) honest flywheel output, cross-checked via Ford's untouched OEM torque-to-IQ model minus engine friction and locked-gear road-dyno telemetry.

| Metric | Restored Stock | Old Shop Remap | Final Stage 1 (v23.2 / v23.3) |
| :--- | :--- | :--- | :--- |
| Peak flywheel output (honest brake) | 141.4 PS / 332.9 Nm (OEM model) | ~145–157 PS / ~312–332 Nm (choked by Smoke #2) | **180–183 PS / 375–385 Nm** |
| 80–120 km/h · 140–180 km/h | 10.34 s · (not run) | 8.41 s · (not run) | **7.83 s · 27.95 s** (8.04 s faster than v23) |
| WOT at 2,500 mbar MAP clamp | 1.1–1.3% (2,080–2,250 mbar) | **82.2% pegged flat** (~2.7–2.8 bar blind) | **5.0% brief spool only** (2,376–2,428 mbar) |
| 3,500–4,000 RPM MAF (med / max) | 108.4 / 123.3 g/s | **161.1 / 166.2 g/s** (overworked turbo) | **131.5 / 153.9 g/s** (16.9:1 median AFR) |
| Fuel rail tracking & ceiling | 1,586 bar med (1,672 peak) | **1,728–1,800 bar spikes** (`P0087` muted) | **+0.8 bar med error** (1,650 bar ceiling intact) |
| Hidden fault monitors | 0 safety kills (DPF/EGR only) | **57 silent debounce kills** + 15 safety DTCs | **0 safety kills** (all protections restored) |
| CAN torque & TCM clamping | Accurate 1:1 (469 mA WOT `SLT`) | **~10% spoofed low** (clutches under-clamped) | **Accurate 1:1** (352 mA WOT `SLT` = higher pressure) |
| Warm idle stability | Smooth (5.2 RPM std dev) | ~3× higher jitter (felt on restore) | **Smooth (5.2 RPM std dev)** |

![WinOLS-style 3D surface dashboard comparing v23.3_final against factory stock wireframes](./assets/winols-3d-maps.png)

**Threat-modeling the stopping point:** On stock hardware, `~180–183 PS` sits right on the physical margin. High-RPM VNT duty is down to `3.5–6.0%`, the OEM MAP sensor clips at `2.5 bar`, Ford's rail limiters cap at `1,650 bar`, and the Aisin `TF-80SC` gearbox stays durable long-term under `~400 Nm`. An HS-CAN probe of the gearbox controller (`0x7E1`) confirmed it already runs Ford's latest `7G9N-14C337-FK` strategy, and because flashing a Renesas SuperH TCM carries high brick cost for minimal gain on a hydraulic torque-converter box, I left it stock. Once the ECU stopped spoofing torque, TCM telemetry showed main line-pressure solenoid current (`SLT`, where lower current raises pressure) dropping cleanly from `469 mA` stock to `352 mA` at full load. Day to day, shifts are crisp, warm idle is flat, exhaust smoke is zero, and the fuel gauge reads honestly.

---

## 5. LLM-assisted RE with zero trust on write paths

Treating an LLM as a high-throughput reversing assistant solved the scale bottleneck: lifting `2 MiB` of raw PowerPC disassembly into readable C, classifying `8,398` changed bytes across `4,784` references, and chasing call targets like `0x5CF024`, `0x5CEE88`, and `0x5C6CFC`. Doing that manually in a disassembler would have taken weeks.

Write paths operated under a strict zero-trust boundary. Every map offset and branch condition had to verify directly in MPC561 assembly; the flasher enforces deterministic offline `CRC-32/MPEG-2`, `Cks2` invariance, header/tail guards, and hardware-serial confirmation before opening CAN; and live `$23` SRAM telemetry across eight revisions caught physical limits that static binary analysis can never expose.

---

## 6. Toolkit & RE notes

All scanners, official-SBL backup/write tools, `$23` SRAM + `TF-80SC` loggers, road-dyno scripts, and offline tests live in [barisuraz/sid206-toolkit](https://github.com/barisuraz/sid206-toolkit) (no OEM binaries, drive logs, VINs, serials, or secrets).

- [README.md](https://github.com/barisuraz/sid206-toolkit/blob/main/README.md) — installation, arming guards, and CLI examples (`sid206 obd|re|audit|backup|flash|log-tcm|dyno`)
- [docs/sid206-firmware-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sid206-firmware-re.md) — complete `MPC561` memory map, CVNs, `$27/$23/$31` tables & DTC layout
- [docs/sbl-6g91-14c273-dh-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sbl-6g91-14c273-dh-re.md) — `6G91-14C273-DH.vbf` SBL disassembly, scheduler, dispatch table & call-graph proof
- [docs/tune-audit-case-study.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/tune-audit-case-study.md) — full `8,398`-byte breakdown & TunerPro map offset table
