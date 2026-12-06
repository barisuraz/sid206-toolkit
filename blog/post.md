`SIEMENS SID206 · MPC561 POWERPC (BE) · UDS / HS-CAN · J2534`

# Overclocking my car: reverse-engineering a Ford SID206 ECU from 130 to 183 HP

*By Baris Uraz · Updated 6 December 2026 · ~6 min read*

I bought a 2011 Ford Mondeo Mk4.5 estate (2.0 TDCi, DW10BTED4, Aisin `TF-80SC` 6-speed automatic, ~300,000 km) thinking the injectors were healthy and the ECU ran stock firmware aside from a previous owner's physical DPF and EGR delete.

Bench testing later forced replacing all four piezo injectors, and a raw UDS `$19 02` query returned a `P0089` fuel-pressure code that never lit the dashboard check-engine lamp. In the factory `0x04BC64` DTC table, `P0089` carries fault-class byte `0x10`, confirmed non-MIL.

To check what was actually flashed without prying open the case, I analyzed a matching 2 MiB stock binary offline and dumped the car's 256 KiB calibration over HS-CAN via Ford's official Secondary Bootloader (`$35 RequestUpload`). Attributing all **8,398 modified bytes** showed an undisclosed remap: **57 fault monitors** disabled ahead of the DTC table, skewed fueling tables under-reporting torque to the gearbox, stripped thermal protections, and a 2.5-bar MAP sensor pinned flat for **82.2%** of full throttle.

Rebuilding from pure stock tables restored every disabled safety check and brought the car cleanly to 180–183 PS (375–385 Nm) while cutting MAP sensor saturation to 5.0%.

**Key metrics at a glance:**
- **57:** Fault monitors disabled in debounce layer (`r5 = 0`)
- **82.2% → 5.0%:** WOT frames saturated at 2,500 mbar MAP clamp
- **180–183 PS:** Verified flywheel output (375–385 Nm, zero smoke)
- **118 → 0:** Rail drops >100 bar eliminated via `$23` SRAM logs

![2011 Ford Mondeo Mk4.5 2.0 TDCi estate](./assets/mondeo-estate.jpg)

---

## 1. Firmware layout, `$27` LFSR, and flash readout via Ford's SBL

Opening a 15-year-old sealed aluminum ECU for BDM access risks cracking the PCB, so I started offline with a matching 2 MiB stock `.FLS` image (`8G91-12K532-AC`). Disassembly shows a **32-bit big-endian `MPC561/MPC562` PowerPC** MCU running `ERCOSEK V4.1.16 MPC555`, not TriCore as on later SID208 units. (Never flash a donor `.EPR` EEPROM either; it holds PATS immobilizer keys, VIN, and injector trims.)

Static analysis verified the `CRC-32/MPEG-2` block checksums bit-for-bit and located a secondary runtime checksum (`Cks2`, caller `0x562E0C`) that continuously hashes `0x040240–0x040544` while driving. Modifying bytes in that range faults the ECU even when the header CVN (Calibration Verification Number) checks out.

```text
Region        File Offset          CPU Virtual Address      Notes
Bootloader    0x000000..0x03FFFF   0x00000000..0x0003FFFF   1:1 mapped; reset @ 0x000100 -> 0x00009F36
Calibration   0x040000..0x07FFFF   0x00840000..0x0087FFFF   +0x800000; SDA2 r2 = 0x00848534; Cks2 @ 0x040240..0x040544
Application   0x080000..0x1CFFFF   0x00480000..0x005CFFFF   +0x400000; ERCOSEK V4.1.16 MPC555 RTOS
Internal SRAM (runtime only)       0x007F8000..0x007FFFFF   32 KiB; r13 = 0x007FFFF0; $23 exposes 2 sub-windows
```

Programming session (`10 02`) and extended diagnostics (`10 03` Level `0x03`) sit behind UDS `$27 SecurityAccess`. As documented in Van den Herrewegen and Garcia's ESORICS 2018 paper *Beneath the Bonnet*, Ford uses a 24-bit modified Galois LFSR (`init = 0xC541A9`, `tap = 0x909028`) clocked 64 rounds over a 3-byte seed and 5-byte secret.

Public Ford keygen scripts fail on SID206 because the handlers (`0x02E2C8` in Boot, `0x19FCA0` in App) load the 5-byte secret (`0x022231` and `0x0A26CE`) in reverse byte order. Because the shift register is linear over `GF(2)`, recovering the 40-bit secret from a single `(seed, key)` CAN pair takes milliseconds. Extracting those tables directly from the stock `.FLS` image yields the fixed 40-bit keys shared across Ford SID206 units:

```text
Session  Level  Offset    Flash Bytes      LFSR Key (reversed)  Notes
10 02    0x01   0x022231  A3 B2 C0 14 92   9214C0B2A3           Boot / SBL flashing
10 03    0x01   0x0A26C9  A3 B2 C0 14 92   9214C0B2A3           App Level 0x01 (same key)
10 03    0x03   0x0A26CE  24 31 DE F9 46   46F9DE3124           Unlocks $23 SRAM & $31
10 03    0x11   0x0A26D3  00 00 00 00 00   (RAM r13 - 0x749e)   Delay-gated / runtime
```

Unlocking Level `0x03` enabled `$23 ReadMemoryByAddress`, though its bounds table (`0x1A565C`) rejects every flash address with `NRC 0x31`. It only permits reads inside two internal SRAM windows: `0x007F8940..0x007F8ADF` and `0x007F8B90..0x007FF7FF`.

Rather than uploading custom PowerPC shellcode over RAM on a daily driver, I unpacked Ford's official Secondary Bootloader referenced inside Boot (`6G91-14C273-DH.vbf` at `0x004290`). Disassembling that 32 KiB RAM payload showed that Ford's unmodified SBL implements **UDS `$35 RequestUpload`** (flash read) alongside **`$34 RequestDownload`** (flash write).

Static call-graph inspection confirmed that `flash_erase` (`0x007FCA84`) and `flash_write` (`0x007FC920`) are unreachable from the `$35` dispatch path. A Python script on macOS over a Tactrix OpenPort 2.0 J2534 cable then read the car's live 256 KiB calibration in ~35 seconds with CRC-16 checks. (Full notes in [firmware-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sid206-firmware-re.md) and [sbl-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sbl-6g91-14c273-dh-re.md).)

```text
1. App -> Boot  : 10 02 (engine-off check @ 0x005A52D4 -> jumps to Bootloader)
2. Unlock Boot  : 27 01 -> 27 02 <key> (Boot 5-byte secret @ 0x022231, reversed bytes)
3. Load SBL     : Upload 3 official VBF SRAM segments via 34 -> 36 -> 37 (CRC-16 verified)
4. Start SBL    : 31 01 03 01 00 7F E2 54 -> confirm heartbeat 22 D1 00 -> 62 D1 00 02
5. Read ($35)   : 35 00 44 00 84 00 00 00 04 00 00 -> 1,041 × 252 B chunks (~35 s) -> 37 CRC-16
6. Write ($34)  : Offline Cks2/CVN check -> 31 01 FF 00 erase -> 34/36/37 + FF 01 CRC-16 -> 11 01 reset
```

---

## 2. Static diff against stock: attributing 8,398 modified bytes

Diffing the extracted 256 KiB calibration against stock confirmed it was not stock aside from DPF/EGR switches. Using 4,784 disassembled PowerPC cross-references, `sid206 audit` classified all **8,398 changed bytes** with zero bytes unaccounted for.

![All 8,398 modified bytes mapped to calibration tables or firmware patches](./assets/audit-breakdown.png)

Disassembly of fault handler `0x50A9AC` explains why standard DTC editors missed most of the disabled checks. Before consulting the 279-entry DTC definition table (`0x04ABC4–0x04CA48`), the handler reads a debounce matrix (`0x048E84–0x049086`) for step increment `r5`. When `r5 == 0`, the branch at `0x50AA70` / `0x50AAEC` clears `fault_active` and returns before the DTC table is ever reached.

```c
/* Simplified from MPC561 disassembly @ 0x50A9AC (callers @ 0x0A5774+) */
uint8_t step = debounce_matrix[id].step;     /* 0x048E84..0x049086 (r5) */
if (step == 0) {                             /* 0x50AA70 / 0x50AAEC */
    fault_active[id] = 0;                    /* cleared before DTC table is reached */
    return;
}
/* Layer 2: reached only after debounce counter hits threshold (r6) */
dtc_entry_t *e = &dtc_table[id];             /* 0x04ABC4..0x04CA48 (279 x 28 B) */
report_dtc(e->pcode, e->ftb, e->mil_class);
```

Across the 8,398 modified bytes, the audit uncovered four distinct groups of issues:

- **57 silent debounce-layer kills:** Of 86 disabled monitor descriptors, only 29 appeared in the DTC table. The other 57 looked 100% stock in normal DTC diffs, including low rail pressure (`P0087`, leaving only non-MIL `P0089`), all four piezo injectors (`P0201–P0204`, `P1201–P1204`, `P1551–P1554`), pedals, cooling fan, A/C pressure (hit by a broad `P14xx` wipe), 12 ABS/TCM/crash CAN codes, and CPU self-test `P0606`.
- **Skewed Torque-to-IQ tables (2,827 B):** Twenty tables converting torque to fuel quantity were inflated +8–10% above 200 Nm instead of raising torque limiters cleanly. That under-reported real torque by ~10% over CAN to the Aisin gearbox and roughened warm idle.
- **Flattened limiters and sensor corruption:** Coolant overheat derate (`0x0790E2`) was zeroed, thermal and altitude limiters flattened to 450 Nm, limp-home flattened to 300 Nm, boost limits pushed to 2,670 mbar even at 100 °C, and an NTC temperature lookup shifted from 115 °C to 205 °C.
- **Untouched Smoke Limiter #2:** Smoke Limiter #1 was raised to 64.7 mg, while Smoke Limiter #2 (`0x069A62`) remained 100% stock at 54.0 mg (4,000 RPM).

The car arrived with its DPF and EGR physically removed by a previous owner, and this repository intentionally ships no emissions-delete tools or calibration builders. Before tuning for power, I flashed pure stock tables back, kept only the switches matching physical hardware on the car (trivial to revert if refitted), re-enabled all 57 safety monitors, and watched warm idle settle to 5.2 RPM std dev. ([Full byte breakdown](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/tune-audit-case-study.md).)

---

## 3. Dynamic analysis over `$23` SRAM: four issues missed statically

Standard 5–10 Hz OBD PID polling is too coarse to catch brief rail pressure drops, VNT (variable-nozzle turbo) vane oscillation, or torque-converter slip during shifts. Polling the whitelisted `$23` SRAM windows alongside synchronized `TF-80SC` gearbox telemetry across eight flash revisions exposed four issues static disassembly missed.

### 3.1 High-pressure pump flow ceiling (`v2` vs `v2.1`)

![Live $23 SRAM telemetry caught 118 rail drops >80 bar before dialing fuel inside physical pump capacity](./assets/rail-ceiling-v2-vs-v21.png)

Demanding 75–79 mg/stroke at 1,600 bar in an early test build (`v2`) exceeded what the 300,000 km fuel pump could supply in the midrange. Actual rail pressure dropped more than 80 bar below target 118 times, dipping to -195 bar near 2,900 RPM.

Reducing peak demand to 70.5–72 mg/stroke (`v2.1`) cut >80 bar drops from 118 to 1 (and 0 over 100 bar), lifting measured output at 2,875 RPM from 103.5 to 125.6 PS.

> **Finding: requesting less fuel gained +22.1 PS:** When rail pressure collapses, injector duration lengthens past optimal combustion phasing. Trimming peak fuel demand by ~6 mg/stroke held rail pressure on target and added +22.1 PS at 2,875 RPM.

### 3.2 Automatic Drive pedal branch (`0x07873E`) and twin curve (`0x0485B4`)

![Automatic Drive branches past standard pedal maps to pedal-vs-speed table 0x07873E](./assets/auto-pedal-0x07873e.png)

Editing all six standard Driver's Wish maps (`0x051AE0–0x0524E0`) had zero effect at half throttle in Drive. Disassembly at `0x5CF024` explained why: when an automatic transmission is in Drive, control flow bypasses all six maps and indexes a 16×16 pedal-vs-speed table at `0x07873E` (which also tapers output 25–32% above 180 km/h).

Cross-referencing `0x5CEE88` later uncovered a matching 1D curve at `0x0485B4` used as the denominator for the PCM-to-TCM load ratio above 160 km/h. Updating both tables together restored throttle response and high-speed kickdowns.

### 3.3 The 2,500 mbar MAP clamp blind spot

In stock SID206 firmware, the MAP (manifold absolute pressure) ADC linearization table clamps flat at 4.751 V = 2,500.0 mbar. On `v23.1`, targeting 2,460 mbar while keeping VNT vanes too closed pushed 29.1% of full-throttle samples into that 2,500 mbar wall, driving VNT duty down to 1.9% and increasing exhaust backpressure.

Lowering target boost to 2,430–2,440 mbar and pre-opening the high-RPM VNT feedforward floor (-9% to -29%, 8% floor) cut sensor-ceiling touches 6× (down to 5.0%), reduced boost oscillation, and lifted 4,000–4,250 RPM median power from 157.3 to 162.4 PS.

> **Finding: PID error reads 0 above the 4.751 V MAP clamp:** If target boost is 2,500 mbar and actual pressure spikes to 2,650 mbar, the clamped ADC still reports 2,500 mbar to the PID controller. Error reads 0 mbar, so the ECU does not open the turbo vanes to bleed the transient spike.

### 3.4 Additive fueling path in `0x5C6CFC`

Early `v2.1` pulls produced black haze on tip-in, and logs showed injected fuel reaching 76.1 mg despite Smoke #1 stopping at 71.5 mg. Disassembling `0x5C6CFC` revealed two extra terms: an altitude-indexed smoke offset map (`0x069C42`, adding +0.7–1.3 mg at Ankara's ~850 m elevation) and Pilot A pre-injection summing below 3,750 RPM.

Reverting 1,500–2,000 RPM spool smoke rows to stock eliminated tip-in haze. Aligning Smoke #1 and #2 at a clean 16.5–16.9:1 air-fuel ratio with warm full-load SOI (+1.0° to +2.5°) and warm eco-cruise SOI (+0.4° to +1.5° at 1,500–2,500 RPM, coolant >= 77 °C) removed visible smoke while holding rail within +0.8 bar of target under Ford's untouched 1,650 bar ceiling.

---

## 4. Sea-level log comparison and hardware limits

Comparing early October sea-level logs from the inherited remap against Istanbul sea-level logs (1,022–1,023 mbar baro, clean pulls to 189 km/h) showed that the old remap delivered **25–35 PS less power** than our final calibration while pushing the turbo well past sensor range.

![Old shop remap pegged at the 2,500 mbar MAP clamp vs final Stage 1 making 181–183 PS cleanly](./assets/blind-overboost-vs-final.png)

Because the previous tune raised boost limits to 2,670 mbar, left VNT stock, and disabled `P003A`, `P2566`, `P0048`, and `P0108`, mass airflow climbed to 161.1 g/s median (166.2 g/s peak, implying ~2.7–2.8 bar absolute boost). The MAP sensor clamped at 2,490 mbar for 82.2% of WOT and rail spiked to 1,728–1,800 bar, yet because Smoke Limiter #2 stayed stock at 54.0 mg, peak output stalled at ~145–157 PS.

Our final Stage 1 (`v23.2` logged at sea level, refined to `v23.3_final` with a final midrange torque and VNT trim, 0 unaccounted bytes out of 6,819) runs **300–400 mbar less real boost** (131.5 g/s MAF) and produces **180–183 PS** (375–385 Nm) flywheel output, cross-checked via Ford's untouched OEM torque-to-IQ curve minus engine friction and locked-gear road-dyno telemetry.

| Metric | Restored Stock | Old Shop Remap | Final Stage 1 (v23.2 / v23.3) |
| :--- | :--- | :--- | :--- |
| Peak flywheel output (brake) | 141.4 PS / 332.9 Nm (OEM model) | ~145–157 PS / ~312–332 Nm (choked by Smoke #2) | **180–183 PS / 375–385 Nm** |
| 80–120 km/h · 140–180 km/h | 10.34 s · (not run) | 8.41 s · (not run) | **7.83 s · 27.95 s** (8.04 s faster than v23) |
| WOT at 2,500 mbar MAP clamp | 1.1–1.3% (2,080–2,250 mbar) | **82.2% pegged flat** (~2.7–2.8 bar blind) | **5.0% brief spool only** (2,376–2,428 mbar) |
| 3,500–4,000 RPM MAF (med / max) | 108.4 / 123.3 g/s | **161.1 / 166.2 g/s** (overworked turbo) | **131.5 / 153.9 g/s** (16.9:1 median AFR) |
| Fuel rail tracking & ceiling | 1,586 bar med (1,672 peak) | **1,728–1,800 bar spikes** (`P0087` muted) | **+0.8 bar med error** (1,650 bar ceiling intact) |
| Disabled fault monitors | 0 safety kills (DPF/EGR only) | **57 silent debounce kills** + 15 safety DTCs | **0 safety kills** (all protections restored) |
| CAN torque & TCM line pressure | Accurate 1:1 (469 mA WOT `SLT`) | **~10% under-reported** (clutches under-clamped) | **Accurate 1:1** (352 mA WOT `SLT` = higher pressure) |
| Warm idle stability | Smooth (5.2 RPM std dev) | ~3× higher jitter (felt on restore) | **Smooth (5.2 RPM std dev)** |

![WinOLS-style 3D surface dashboard comparing v23.3_final against factory stock wireframes](./assets/winols-3d-maps.png)

**Hardware limits and stopping point:** On stock hardware, ~180–183 PS sits at the practical margin. High-RPM VNT duty is down to 3.5–6.0%, the OEM MAP sensor saturates at 2.5 bar, Ford's rail limiters cap at 1,650 bar, and the Aisin `TF-80SC` gearbox is rated for long-term durability under ~400 Nm.

An HS-CAN probe of the gearbox controller (`0x7E1`) confirmed it already runs Ford's latest `7G9N-14C337-FK` calibration, and since modifying a Renesas SuperH TCM carries high brick cost for minimal gain on a hydraulic torque-converter box, I left it stock. Once the ECU reported accurate torque again, TCM logs showed main line-pressure solenoid current (`SLT`, where lower current raises pressure) dropping from 469 mA stock to 352 mA under full load. In daily driving, shifts are cleaner, warm idle is steady, exhaust smoke is gone, and fuel-gauge estimates track consistently.

---

## 5. Notes on LLM-assisted disassembly

An LLM primarily solved the throughput problem: lifting 2 MiB of PowerPC disassembly into readable C, classifying 8,398 modified bytes across 4,784 references, and tracing call sites like `0x5CF024`, `0x5CEE88`, and `0x5C6CFC`. Doing that manually in a disassembler would have taken weeks.

Nothing touching flash relied on LLM output directly. Every table address and branch condition was verified against MPC561 assembly, the flasher enforces offline `CRC-32/MPEG-2`, `Cks2` invariance, header/tail guards, and hardware-serial confirmation before opening CAN, and live `$23` SRAM logs across eight revisions exposed physical limits static disassembly alone cannot show.

---

## 6. Code and documentation

All scanners, official-SBL backup/write tools, `$23` SRAM + `TF-80SC` loggers, road-dyno scripts, and offline tests live in [barisuraz/sid206-toolkit](https://github.com/barisuraz/sid206-toolkit) (no OEM binaries, drive logs, VINs, or serials).

- [README.md](https://github.com/barisuraz/sid206-toolkit/blob/main/README.md) — installation, arming guards, and CLI examples (`sid206 obd|re|audit|backup|flash|log-tcm|dyno`)
- [docs/sid206-firmware-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sid206-firmware-re.md) — complete `MPC561` memory map, CVNs, `$27/$23/$31` tables & DTC layout
- [docs/sbl-6g91-14c273-dh-re.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/sbl-6g91-14c273-dh-re.md) — `6G91-14C273-DH.vbf` SBL disassembly, scheduler, dispatch table & call-graph proof
- [docs/tune-audit-case-study.md](https://github.com/barisuraz/sid206-toolkit/blob/main/docs/tune-audit-case-study.md) — full 8,398-byte breakdown & TunerPro map offset table
