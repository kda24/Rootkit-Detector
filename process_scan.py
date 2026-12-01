"""Scan running processes for suspicious characteristics."""
import psutil

SUSPICIOUS_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")


def scan():
    findings = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
        try:
            info = proc.info
            exe = info.get("exe") or ""
            pid, name = info["pid"], info["name"]

            if exe.endswith(" (deleted)"):
                findings.append({
                    "module": "process_scan", "severity": "HIGH",
                    "message": f"Process {name} (PID {pid}) runs from a deleted binary",
                    "details": {"pid": pid, "exe": exe},
                })

            if exe.startswith(SUSPICIOUS_DIRS):
                findings.append({
                    "module": "process_scan", "severity": "MEDIUM",
                    "message": f"Process {name} (PID {pid}) executes from a temp directory",
                    "details": {"pid": pid, "exe": exe},
                })

            if info.get("username") == "root" and not info.get("cmdline") and pid > 2 and exe:
                findings.append({
                    "module": "process_scan", "severity": "LOW",
                    "message": f"Root process {name} (PID {pid}) has an empty command line",
                    "details": {"pid": pid, "exe": exe},
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return findings
