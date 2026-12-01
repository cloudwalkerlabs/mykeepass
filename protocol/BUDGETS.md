# M0 budgets and baseline evidence

Budgets are frozen for review before Compose measurements. Targets below are
engineering acceptance limits, not measured Compose performance. Changes require
a recorded M3 gate/architecture review, not a silent update after a failing run.
Iced remains the default until native qualification completes.

## Acceptance limits

Use release builds, identical synthetic content/KDF, host class, power state and
measurement tools for paired Iced/Compose comparisons. Report median and p95,
sample counts and cold/warm distinctions; never compare debug with release.
Unless noted, the applicable limit is the **stricter** of absolute and paired
regression thresholds. Host-specific results do not qualify mobile devices.

| Metric | Absolute budget | Paired regression limit | Measurement boundary |
| --- | --- | --- | --- |
| Non-I/O command round trip p95 | 10 ms | 5 ms added to Iced worker round trip | typed client submit through decoded receipt; exclude UI debounce |
| Changed-query search, 10,000 entries p95 | 100 ms | 25 ms added to Iced projection | engine plus bridge/decode; ≤200 returned rows; no cached query |
| Input-to-visible search p95 | 250 ms | 50 ms added | includes debounce/layout/frame delivery |
| Cold packaged startup p95 | 2,000 ms | 1,000 ms added | process launch to usable unlock screen; 20 fresh processes |
| Peak unlock RSS, 10,000 entries / 64 MiB Argon2id | 512 MiB | 2x paired Iced peak | process tree including JVM/native allocations; sample ≤10 ms |
| Unlocked open-window steady RSS | 350 MiB | 200 MiB added | 30s idle after unlock, 10,000 entries |
| Locked tray-only steady RSS | 200 MiB | 150 MiB added | 30s after completed lock and hidden window |
| Desktop installed application size | 250 MiB | 220 MiB added | app/JVM/Rust/native libs/proxy/licenses; exclude OS shared libs |
| Desktop compressed download size | 150 MiB | 130 MiB added | same architecture, compression and signing treatment |
| Production-KDF unlock p95 | 1,000 ms | 25% plus 25 ms added | same vault/host/KDF, exclude user prompt time |

Worker operations that perform filesystem/native IPC have no 10 ms completion
promise: instead UI callbacks and control admission must remain below 16 ms p95
under fault injection. No admitted lock/shutdown can deadlock on saturated normal
queues. Required cleanup failures remain explicit rather than time out as success.
M5 must separately set physical-device KDF/memory limits before mobile release.

## Reproducible isolated harness

`crates/mykeepass-app/src/migration_baseline.rs` is an opt-in ignored test. It
uses the real Iced startup loader/projection code, a VaultWorker and a private
10,000-entry vault, memory keychain/clipboard, unavailable biometrics and no tray.
No native window, display session, notification or real user state is accessed.
Temporary vault/config files clean up through TempDir, including test failures.
Production defaults: KDBX 4.1, AES-256-CBC, Argon2id 64 MiB / 2 iterations /
4 lanes, gzip. Entries have synthetic titles and protected passwords. No
attachments/history/WebDAV are present; this is a reproducible small-content
scaling fixture, not worst-case database size coverage.

```
cargo test -p mykeepass-app --lib --release --locked \
  migration_baseline::isolated_iced_baseline -- --ignored --exact --nocapture --test-threads=1
```

For process memory, first build with `--no-run`, then run the emitted executable
directly under `/usr/bin/time -l` on macOS (or `/usr/bin/time -v` on Linux).
Do not measure Cargo as if it were the application. The opt-in test reports
headless startup n=20 (same process, warm libraries), cold/cached projections and
changed queries n=50, worker command n=100, sequential production unlock n=10.
It has no flaky timing assertions. CI checks correctness; reviewers compare
reported diagnostics against the appropriate budgets.

## Initial observations, 2026-12-01

Source baseline `4f68bf7` plus the opt-in measurement harness; macOS 27.2 build
26B123, aarch64, Rust 1.100.0 (0ef1bc386), default Cargo release optimization.
Measurements below are one process run; repeat paired runs for qualification.
Hardware: Apple M3 Max (Mac15,11), 36 GiB RAM, AC power (captured immediately
after the measurements). No network or native platform services were used.
Exact host names and private paths omitted.

| Headless diagnostic | Median | p95 | Samples |
| --- | --- | --- | --- |
| Warm loader through first view construction | 0.122 ms | 0.156 ms | 20 |
| Cold projection (new cache), 10,000 entries | 1.572 ms | 1.876 ms | 50 |
| Repeated cached projection | 0.001 ms | 0.001 ms | 50 |
| Changed-query projection | 1.182 ms | 1.278 ms | 50 |
| Worker revision round trip | 0.007 ms | 0.020 ms | 100 |
| Unlock 10,000 entries, production KDF | 105.500 ms | 165.295 ms | 10 |

Direct test-process maximum RSS was 281,083,904 bytes (268.1 MiB); macOS peak
memory footprint was 207,733,360 bytes (198.1 MiB). These cover the **entire test
process**, including startup/projection/allocation history, not an isolated unlock
peak or native open-window/tray steady state. The synthetic KDBX was 470,597 bytes;
UUIDs and ciphertext change per run. This is not an installed-package measurement.

## Open native baseline gate and paired M3 measurements (2026-12-02)

### Isolated native macOS arm64 paired run (Apple M3 Max)

Paired isolated native benchmarks were collected on `2026-12-02` on macOS 27.2
(`arm64`, Apple M3 Max, 36 GiB RAM, AC power) using release builds of both the
Iced app (`crates/mykeepass-app/examples/isolated_iced_bench.rs` with injected
memory keychain/clipboard, unavailable biometrics, no tray, and fresh temporary
`--data-dir`) and the packaged Compose Desktop app
(`MyKeePassCompose.app`, `jpackage` + JDK 21 runtime + release
`libmykeepass_bridge.dylib`), orchestrated by [`tools/bench_m3_native.py`](../tools/bench_m3_native.py)
against one shared disposable 10,000-entry KDBX 4.1 vault (547,061 bytes,
AES-256-CBC, Argon2id 64 MiB / 2 iterations / 4 lanes, gzip, generated by
`crates/mykeepass-core/examples/gen_synthetic_vault.rs`). Window size was
`1180x760` on macOS Retina (2x HiDPI). Packaged macOS `.app` and `.dmg` sizes
for Iced were built via `packaging/macos/build_app.sh` (includes `mykeepass`,
`mykeepass-proxy`, icons, and `THIRD_PARTY_LICENSES.html`, ad-hoc signed).

| Metric | Absolute budget | Paired limit | Iced native (M0) | Compose Desktop (M3) | Result |
| --- | --- | --- | --- | --- | --- |
| Non-I/O command round trip p95 | 10 ms | +5 ms (5.02 ms) | 0.020 ms (M0) | 0.165 ms (M2 release `engine.status`, n=200) | **PASS** |
| Changed-query search, 10,000 entries p95 (no debounce) | 100 ms | +25 ms (26.28 ms) | 1.278 ms (M0) | 9.23 ms (med 7.84 ms, release Rust + Compose UI state, n=20) | **PASS** |
| Input-to-visible search p95 (with debounce + layout/frame) | 250 ms | +50 ms (180.89 ms) | 130.89 ms (med 124.41 ms, n=50) | 110.14 ms (med 107.79 ms, n=50) | **PASS** |
| Cold packaged startup p95 (n=20 fresh processes) | 2,000 ms | +1,000 ms (1,321.27 ms) | 321.27 ms ready / 352.87 ms wall (med 248.50 ms) | 992.49 ms ready / 1,116.59 ms wall (med 915.58 ms) | **PASS** |
| Production-KDF unlock (10k entries, 64 MiB Argon2id) | 1,000 ms | +25% + 25 ms | 146.12 ms (1st unlock) | 218.74 ms (1st cold-JIT unlock + initial 200-row search) | **PASS (abs); note cold-JIT + search** |
| Peak unlock RSS (10k entries / 64 MiB Argon2id, <=10 ms polling) | 512 MiB | 2x Iced (650.5 MiB) | 325.25 MiB | 411.27 MiB (429.69 MiB overall peak; 1.26x Iced) | **PASS** |
| Unlocked open-window steady RSS (30s idle, 10k entries) | 350 MiB | +200 MiB (499.62 MiB) | 299.62 MiB | 426.69 MiB (+127.07 MiB over Iced) | **OPEN: passes paired, exceeds 350 MiB abs (+76.7 MiB)** |
| Locked tray-only steady RSS (30s idle, hidden window) | 200 MiB | +150 MiB | 297.36 MiB (window open; no tray in M3 bench) | 429.59 MiB (window open; no tray hide in M3 yet) | **OPEN: requires M4 tray-hide measurement** |
| Desktop installed application size (macOS arm64) | 250 MiB | +220 MiB (236.91 MiB) | 16.91 MiB (`MyKeePass.app`) | 117.29 MiB (`MyKeePassCompose.app`; ~120 MiB w/ proxy) | **PASS** |
| Desktop compressed download size (macOS arm64 DMG) | 150 MiB | +130 MiB (137.20 MiB) | 7.20 MiB (`MyKeePass-0.1.0.dmg`) | 60.20 MiB (`MyKeePassCompose-1.0.0.dmg`) | **PASS** |

Additional mobile artifact note: unminified release `android-app-release-unsigned.apk`
(arm64-v8a with release `libmykeepass_bridge.so`) measured **11 MiB**.

### Diagnostic notes and remaining native gates

- **Why unlocked steady RSS exceeded 350 MiB on macOS Retina:** Retesting
  Compose Desktop with an aggressively bounded JVM heap (`-Xms32m -Xmx192m` +
  G1 periodic GC) produced 437.42 MiB unlocked / 437.69 MiB locked steady RSS
  (and added a startup outlier), confirming the steady RSS delta is driven by
  macOS Retina Metal/Skia GPU backing surfaces, JVM native/metaspace overhead,
  and Rust allocator arenas rather than Kotlin heap growth. Notice Iced
  `tiny-skia` itself consumes 299.62 MiB on macOS Retina (`1180x760` @ 2x).
  Budgets are **not** silently loosened here; resolving open-window and
  tray-hidden RSS (including disposing the Compose window / Skia surface when
  minimized to tray) is an explicit M4 engineering gate before cutover.
- **Remaining multi-OS native baselines:** Isolated native paired baselines on
  Linux (private Xvfb/D-Bus session) and Windows, plus tray-hidden locked RSS
  once M4 tray integration exists, remain required before M4/M6 qualification.
  Iced remains the default desktop application.
