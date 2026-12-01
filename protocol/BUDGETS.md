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

## Open native baseline gate

M0 is **partially complete**: the initial contract/parity ledger and numerical
budgets are reviewable, and headless evidence is measured. Native cold startup,
input-to-frame latency, peak unlock RSS, open-window/tray-only steady RSS, installed
and compressed package sizes remain **unmeasured** under an isolated native GUI.
Do not mark M0 fully accepted or interpret native regression ratios until these
paired Iced measurements exist. M1 can review/implement the frozen transport-free
contract after merge; the missing native baseline remains a prerequisite for M3's
performance decision. This is an explicit sequencing clarification, not a passing
M0 acceptance claim or a waiver of the M3/M6 qualification gates.

Native follow-up must use a private Linux D-Bus/Xvfb session or a disposable OS
user/session on other platforms, memory/injected keychain/clipboard and temporary
config/vaults. No authorized isolated native session was established in this run.
Build the same release app/package with a test-only adapter launcher; track exact
PIDs, sample the entire child-process tree and clean up only those processes.
Record native toolkit/render initialization, fonts, DPI, window size and idle
policy; repeat startup in 20 fresh processes. File/cache-warm and cold runs must
be separate. Use the current release packaging scripts for artifact size; the
standalone executable size is not a package-size substitute.
