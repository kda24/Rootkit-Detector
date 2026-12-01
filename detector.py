"""High-level detector: runs the scanner and builds a report."""
import json
from collections import Counter
from datetime import datetime

from scanner import Scanner

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


class Detector:
    def __init__(self, baseline_path="baseline.json", pid_limit=65536):
        self.scanner = Scanner(baseline_path, pid_limit)
        self.findings = []

    def run(self):
        self.findings = sorted(
            self.scanner.run_all(),
            key=lambda f: SEVERITY_ORDER.get(f["severity"], 9),
        )
        return self.findings

    def summary(self):
        return dict(Counter(f["severity"] for f in self.findings))

    def to_json(self):
        return json.dumps({
            "timestamp": datetime.now().isoformat(),
            "summary": self.summary(),
            "findings": self.findings,
        }, indent=2)

    def print_report(self):
        print("=" * 60)
        print(" Rootkit Detector Report ".center(60, "="))
        print("=" * 60)
        if not self.findings:
            print("[OK] No suspicious indicators found.")
            return
        for f in self.findings:
            print(f"[{f['severity']:<6}] ({f['module']}) {f['message']}")
        print("-" * 60)
        print("Summary:", self.summary())
