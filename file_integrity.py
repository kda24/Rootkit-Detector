"""SHA-256 integrity checks of critical system binaries and config files."""
import hashlib
import json
import os
from datetime import datetime

CRITICAL_FILES = [
    "/bin/ls", "/bin/ps", "/bin/netstat", "/bin/login", "/bin/bash",
    "/usr/bin/ls", "/usr/bin/ps", "/usr/bin/top", "/usr/bin/ss",
    "/usr/bin/find", "/usr/bin/lsof", "/usr/bin/sudo", "/usr/bin/ssh",
    "/usr/sbin/sshd", "/sbin/init", "/etc/passwd", "/etc/shadow",
    "/etc/ld.so.preload", "/etc/ld.so.conf",
]


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot():
    snap = {}
    for path in CRITICAL_FILES:
        real = os.path.realpath(path)
        if os.path.isfile(real):
            try:
                snap[path] = _hash(real)
            except OSError:
                continue
    return snap


def create_baseline(path="baseline.json"):
    data = {"created": datetime.now().isoformat(), "hashes": _snapshot()}
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return len(data["hashes"])


def scan(baseline_path="baseline.json"):
    if not os.path.exists(baseline_path):
        return [{
            "module": "file_integrity", "severity": "INFO",
            "message": f"No baseline at '{baseline_path}'. Run with --baseline on a known-clean system.",
            "details": {},
        }]

    with open(baseline_path) as f:
        baseline = json.load(f)["hashes"]
    current = _snapshot()
    findings = []

    for path, old_hash in baseline.items():
        if path not in current:
            findings.append({
                "module": "file_integrity", "severity": "HIGH",
                "message": f"Critical file missing or unreadable: {path}",
                "details": {"path": path},
            })
        elif current[path] != old_hash:
            findings.append({
                "module": "file_integrity", "severity": "HIGH",
                "message": f"Critical file modified: {path}",
                "details": {"path": path, "expected": old_hash, "actual": current[path]},
            })
    return findings
