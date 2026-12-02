#!/usr/bin/env python3
"""Native Iced release startup diagnostics, never packaged-startup acceptance.

Run inside a private X11/D-Bus session on Linux. Only the supplied benchmark
binary is launched; every sample gets fresh disposable app data. No real vault,
clipboard, keychain or tray is accessed by isolated_iced_bench.
"""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import tempfile
import time

MARKER = re.compile(r"^M0_ICED_READY_FRAME_ACK_MS=([0-9]+(?:\.[0-9]+)?)$", re.MULTILINE)


def summary(values):
    """Nearest-rank p95; retain raw samples in the report."""
    if not values or any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("expected nonnegative finite samples")
    ordered = sorted(values)
    return {
        "n": len(values),
        "median_ms": statistics.median(values),
        "p95_ms": ordered[math.ceil(len(values) * 0.95) - 1],
    }


def capture(binary, samples, timeout):
    rows = []
    with tempfile.TemporaryDirectory(prefix="mkp-startup-") as directory:
        for index in range(samples):
            started = time.monotonic()
            result = subprocess.run(
                [str(binary), "--data-dir", str(Path(directory) / str(index)), "--startup-only"],
                capture_output=True, text=True, timeout=timeout, check=True,
            )
            markers = MARKER.findall(result.stdout)
            if len(markers) != 1:
                raise ValueError("benchmark did not emit exactly one rendered-ready acknowledgement")
            rows.append({
                "ready_frame_ack_ms": float(markers[0]),
                "process_exit_ms": (time.monotonic() - started) * 1000,
            })
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--hardware", required=True)
    parser.add_argument("--power-state", required=True)
    parser.add_argument("--samples", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    if args.samples < 20 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("at least 20 samples and a positive finite timeout are required")
    if args.output.exists():
        parser.error("output exists; use a fresh report path")
    binary = args.binary.resolve(strict=True)
    rows = capture(binary, args.samples, args.timeout)
    report = {
        "revision": args.revision,
        "os": platform.platform(),
        "machine": platform.machine(),
        "hardware": args.hardware,
        "power_state": args.power_state,
        "display": "X11" if os.environ.get("DISPLAY") else "platform native",
        "renderer": "Iced tiny-skia",
        "build": "caller-supplied release benchmark; verify build command in evidence",
        "native_services": "injected memory clipboard/keychain; unavailable biometrics; no tray",
        "scope": "fresh-process, fresh-data rendered-ready acknowledgement including readback",
        "limitations": [
            "not an installed/signed package; no OS cache flush between processes",
            "timing starts inside main; process_exit_ms separately includes process launch/exit",
            "no RSS, KDF, tray-only, keyboard-input or physical presentation qualification",
        ],
        "samples": rows,
        "ready_frame_ack": summary([row["ready_frame_ack_ms"] for row in rows]),
        "process_exit": summary([row["process_exit_ms"] for row in rows]),
    }
    with args.output.open("x") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(json.dumps(report["ready_frame_ack"]))


if __name__ == "__main__":
    main()
