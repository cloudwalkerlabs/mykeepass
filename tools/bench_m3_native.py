#!/usr/bin/env python3
"""Reproducible isolated native M0/M3 paired benchmark for Iced vs Compose Desktop.

Measures cold packaged startup (n=20), production-KDF 10,000-entry unlock,
input-to-visible changed-query search (n=50), peak unlock RSS (<=10ms polling),
30s unlocked open-window steady RSS, 30s locked steady RSS, and packaged
installed/compressed sizes on the same host with identical synthetic KDBX 4.1
content and disposable temp directories.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(len(ordered) * pct / 100.0) - 1))
    return ordered[idx]


def median(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def process_tree_rss_mib(root_pid: int) -> float:
    """Return total RSS in MiB for root_pid and all descendant processes."""
    try:
        out = subprocess.check_output(
            ["ps", "-eo", "pid=,ppid=,rss="],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except subprocess.SubprocessError:
        return 0.0
    children: dict[int, list[int]] = {}
    rss_kb: dict[int, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        try:
            pid, ppid, kb = int(parts[0]), int(parts[1]), int(parts[2])
        except ValueError:
            continue
        children.setdefault(ppid, []).append(pid)
        rss_kb[pid] = kb

    total_kb = 0
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        total_kb += rss_kb.get(cur, 0)
        stack.extend(children.get(cur, ()))
    return total_kb / 1024.0


def dir_size_bytes(path: Path) -> int:
    if path.is_file():
        return path.stat().st_size
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            fp = Path(root) / name
            if not fp.is_symlink():
                total += fp.stat().st_size
    return total


def measure_cold_startup(
    label: str,
    cmd_factory,
    ready_regex: re.Pattern[str],
    runs: int,
    env: dict[str, str],
) -> dict:
    wall_samples: list[float] = []
    ready_samples: list[float] = []
    for i in range(runs):
        with tempfile.TemporaryDirectory(prefix=f"mkp-{label}-boot-{i}-") as tmp:
            cmd = cmd_factory(Path(tmp))
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            try:
                out, err = proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise RuntimeError(f"{label} startup run {i} timed out")
            wall_ms = (time.perf_counter() - t0) * 1000.0
            if proc.returncode != 0:
                raise RuntimeError(
                    f"{label} startup run {i} failed rc={proc.returncode}\nSTDOUT:\n{out}\nSTDERR:\n{err}"
                )
            m = ready_regex.search(out)
            if not m:
                raise RuntimeError(f"{label} startup run {i} missing ready marker:\n{out}\n{err}")
            ready_samples.append(float(m.group(1)))
            wall_samples.append(wall_ms)

    return {
        "runs": runs,
        "ready_median_ms": round(median(ready_samples), 3),
        "ready_p95_ms": round(percentile(ready_samples, 95), 3),
        "wall_median_ms": round(median(wall_samples), 3),
        "wall_p95_ms": round(percentile(wall_samples, 95), 3),
    }


def measure_steady_session(
    label: str,
    cmd: list[str],
    env: dict[str, str],
    prefix: str,
) -> dict:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )

    state = {"phase": "unlock"}
    peak_unlock_rss = 0.0
    overall_peak_rss = 0.0
    unlocked_steady_samples: list[float] = []
    locked_steady_samples: list[float] = []
    stop_event = threading.Event()

    def sampler() -> None:
        nonlocal peak_unlock_rss, overall_peak_rss
        last_steady_ts = 0.0
        while not stop_event.is_set() and proc.poll() is None:
            rss = process_tree_rss_mib(proc.pid)
            if rss > overall_peak_rss:
                overall_peak_rss = rss
            phase = state["phase"]
            if phase == "unlock":
                if rss > peak_unlock_rss:
                    peak_unlock_rss = rss
                time.sleep(0.008)  # <= 10 ms polling during unlock peak
            elif phase in ("unlocked_steady", "locked_steady"):
                now = time.monotonic()
                if now - last_steady_ts >= 0.5:
                    if phase == "unlocked_steady":
                        unlocked_steady_samples.append(rss)
                    else:
                        locked_steady_samples.append(rss)
                    last_steady_ts = now
                time.sleep(0.05)
            else:
                time.sleep(0.02)

    t = threading.Thread(target=sampler, daemon=True)
    t.start()

    unlock_ms: float | None = None
    search_median_ms: float | None = None
    search_p95_ms: float | None = None
    lines: list[str] = []
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            lines.append(line)
            if line.startswith(f"{prefix}_UNLOCK_MS="):
                unlock_ms = float(line.split("=", 1)[1])
                state["phase"] = "search"
            elif line.startswith(f"{prefix}_INPUT_TO_VISIBLE_SEARCH_MS"):
                m_med = re.search(r"median=([0-9.]+)", line)
                m_p95 = re.search(r"p95=([0-9.]+)", line)
                if m_med and m_p95:
                    search_median_ms = float(m_med.group(1))
                    search_p95_ms = float(m_p95.group(1))
            elif line == f"{prefix}_UNLOCKED_STEADY_BEGIN":
                state["phase"] = "unlocked_steady"
            elif line == f"{prefix}_UNLOCKED_STEADY_END":
                state["phase"] = "locking"
            elif line == f"{prefix}_LOCKED_STEADY_BEGIN":
                state["phase"] = "locked_steady"
            elif line == f"{prefix}_LOCKED_STEADY_END":
                state["phase"] = "done"
        proc.wait(timeout=30)
    finally:
        stop_event.set()
        t.join(timeout=2)
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    if proc.returncode != 0:
        raise RuntimeError(f"{label} steady benchmark failed rc={proc.returncode}:\n" + "\n".join(lines))

    return {
        "unlock_ms": round(unlock_ms or 0.0, 3),
        "input_to_visible_search_median_ms": round(search_median_ms or 0.0, 3),
        "input_to_visible_search_p95_ms": round(search_p95_ms or 0.0, 3),
        "peak_unlock_rss_mib": round(peak_unlock_rss, 2),
        "overall_peak_rss_mib": round(overall_peak_rss, 2),
        "unlocked_steady_rss_median_mib": round(median(unlocked_steady_samples), 2),
        "unlocked_steady_rss_final_mib": round(unlocked_steady_samples[-1], 2) if unlocked_steady_samples else 0.0,
        "locked_steady_rss_median_mib": round(median(locked_steady_samples), 2),
        "locked_steady_rss_final_mib": round(locked_steady_samples[-1], 2) if locked_steady_samples else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iced-bench-bin", required=True, type=Path)
    parser.add_argument("--compose-bin", required=True, type=Path)
    parser.add_argument("--gen-vault-bin", required=True, type=Path)
    parser.add_argument("--iced-app", type=Path)
    parser.add_argument("--iced-dmg", type=Path)
    parser.add_argument("--compose-app", type=Path)
    parser.add_argument("--compose-dmg", type=Path)
    parser.add_argument("--startup-runs", type=int, default=20)
    parser.add_argument("--idle-seconds", type=int, default=30)
    parser.add_argument("--output-json", type=Path)
    args = parser.parse_args()

    password = "synthetic-m0-bench-only"
    env = os.environ.copy()
    env["MYKEEPASS_BENCH_PW"] = password

    with tempfile.TemporaryDirectory(prefix="mkp-m3-paired-bench-") as tmp_str:
        tmp = Path(tmp_str)
        vault_path = tmp / "synthetic-10k-prod-kdf.kdbx"
        gen_out = subprocess.check_output(
            [str(args.gen_vault_bin), str(vault_path), "10000", password],
            text=True,
        )
        print(f"[vault] {gen_out.strip()}", flush=True)

        print(f"[iced] measuring cold startup (n={args.startup_runs})...", flush=True)
        iced_startup = measure_cold_startup(
            label="iced",
            cmd_factory=lambda d: [str(args.iced_bench_bin), "--startup-only", "--data-dir", str(d / "data")],
            ready_regex=re.compile(r"M0_ICED_READY_MS=([0-9.]+)"),
            runs=args.startup_runs,
            env=env,
        )

        print(f"[compose] measuring cold startup (n={args.startup_runs})...", flush=True)
        compose_startup = measure_cold_startup(
            label="compose",
            cmd_factory=lambda _: [str(args.compose_bin), "--benchmark-exit-after-ready"],
            ready_regex=re.compile(r"M3_COMPOSE_READY_MS=([0-9.]+)"),
            runs=args.startup_runs,
            env=env,
        )

        print(f"[iced] measuring unlock, 10k search, and {args.idle_seconds}s steady RSS...", flush=True)
        iced_steady = measure_steady_session(
            label="iced",
            cmd=[
                str(args.iced_bench_bin),
                "--data-dir",
                str(tmp / "iced-steady-data"),
                "--vault",
                str(vault_path),
                "--password-env",
                "MYKEEPASS_BENCH_PW",
                "--idle-seconds",
                str(args.idle_seconds),
            ],
            env=env,
            prefix="M0_ICED",
        )

        print(f"[compose] measuring unlock, 10k search, and {args.idle_seconds}s steady RSS...", flush=True)
        compose_steady = measure_steady_session(
            label="compose",
            cmd=[
                str(args.compose_bin),
                "--vault",
                str(vault_path),
                "--password-env",
                "MYKEEPASS_BENCH_PW",
                "--benchmark-steady",
                "--benchmark-idle-seconds",
                str(args.idle_seconds),
            ],
            env=env,
            prefix="M3_COMPOSE",
        )

        sizes: dict[str, float] = {}
        if args.iced_app and args.iced_app.exists():
            sizes["iced_installed_mib"] = round(dir_size_bytes(args.iced_app) / (1024 * 1024), 2)
        if args.iced_dmg and args.iced_dmg.exists():
            sizes["iced_compressed_mib"] = round(dir_size_bytes(args.iced_dmg) / (1024 * 1024), 2)
        if args.compose_app and args.compose_app.exists():
            sizes["compose_installed_mib"] = round(dir_size_bytes(args.compose_app) / (1024 * 1024), 2)
        if args.compose_dmg and args.compose_dmg.exists():
            sizes["compose_compressed_mib"] = round(dir_size_bytes(args.compose_dmg) / (1024 * 1024), 2)

        report = {
            "host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
            },
            "vault_bytes": vault_path.stat().st_size,
            "idle_seconds": args.idle_seconds,
            "iced": {
                "startup": iced_startup,
                "steady": iced_steady,
            },
            "compose": {
                "startup": compose_startup,
                "steady": compose_steady,
            },
            "sizes": sizes,
        }

        rendered = json.dumps(report, indent=2)
        print(rendered, flush=True)
        if args.output_json:
            args.output_json.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
