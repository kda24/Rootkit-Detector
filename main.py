#!/usr/bin/env python3
"""Rootkit Detector - CLI entry point (Linux, run as root for best results)."""
import argparse
import os
import sys

from detector import Detector
from modules import file_integrity


def main():
    p = argparse.ArgumentParser(description="Simple Linux rootkit detector")
    p.add_argument("--baseline", action="store_true",
                   help="Create a file-integrity baseline (run on a known-clean system)")
    p.add_argument("--baseline-file", default="baseline.json")
    p.add_argument("--json", action="store_true", help="Output report as JSON")
    p.add_argument("--output", help="Write report to this file")
    p.add_argument("--pid-limit", type=int, default=65536,
                   help="Highest PID to probe for hidden processes")
    args = p.parse_args()

    if not sys.platform.startswith("linux"):
        sys.exit("This tool currently supports Linux only.")
    if os.geteuid() != 0:
        print("[!] Not running as root - results may be incomplete.\n")

    if args.baseline:
        n = file_integrity.create_baseline(args.baseline_file)
        print(f"[+] Baseline saved to {args.baseline_file} ({n} files hashed)")
        return

    det = Detector(args.baseline_file, args.pid_limit)
    det.run()
    if args.json:
        out = det.to_json()
        print(out)
    else:
        det.print_report()
        out = det.to_json()
    if args.output:
        with open(args.output, "w") as f:
            f.write(out)
        print(f"[+] Report written to {args.output}")

    sys.exit(1 if any(f["severity"] == "HIGH" for f in det.findings) else 0)


if __name__ == "__main__":
    main()
