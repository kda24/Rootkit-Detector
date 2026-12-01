"""Orchestrates all detection modules plus a few extra system checks."""
import os

from modules import file_integrity, hidden_process, process_scan


def check_ld_preload():
    """/etc/ld.so.preload is commonly abused by userland rootkits."""
    path = "/etc/ld.so.preload"
    findings = []
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path) as f:
            entries = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        if entries:
            findings.append({
                "module": "scanner", "severity": "HIGH",
                "message": "/etc/ld.so.preload contains entries (possible userland rootkit)",
                "details": {"entries": entries},
            })
    if os.environ.get("LD_PRELOAD"):
        findings.append({
            "module": "scanner", "severity": "MEDIUM",
            "message": "LD_PRELOAD is set in the environment",
            "details": {"value": os.environ["LD_PRELOAD"]},
        })
    return findings


def check_kernel_modules():
    """Flag kernel modules with names commonly used by public rootkits."""
    known_bad = {"diamorphine", "reptile", "azazel", "adore", "knark", "suterusu", "rootkit"}
    findings = []
    try:
        with open("/proc/modules") as f:
            for line in f:
                name = line.split()[0].lower()
                if name in known_bad:
                    findings.append({
                        "module": "scanner", "severity": "HIGH",
                        "message": f"Known rootkit kernel module loaded: {name}",
                        "details": {"module": name},
                    })
    except OSError:
        pass
    return findings


class Scanner:
    def __init__(self, baseline_path="baseline.json", pid_limit=65536):
        self.baseline_path = baseline_path
        self.pid_limit = pid_limit

    def run_all(self):
        findings = []
        findings += check_ld_preload()
        findings += check_kernel_modules()
        findings += process_scan.scan()
        findings += hidden_process.scan(self.pid_limit)
        findings += file_integrity.scan(self.baseline_path)
        return findings
