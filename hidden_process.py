"""Detect hidden processes by cross-checking several views of the process table.

Views compared:
  1. /proc directory listing
  2. `ps` output
  3. Brute-force PID probing with signal 0
A PID visible in one view but missing from another is suspicious.
"""
import os
import subprocess


def _proc_pids():
    return {int(d) for d in os.listdir("/proc") if d.isdigit()}


def _ps_pids():
    out = subprocess.run(["ps", "-e", "-o", "pid="], capture_output=True,
                         text=True, timeout=20).stdout
    return {int(x) for x in out.split()}


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True  # exists, owned by another user
    except ProcessLookupError:
        return False


def _probe_pids(limit):
    return {pid for pid in range(1, limit + 1) if _alive(pid)}


def scan(pid_limit=65536):
    findings = []
    try:
        with open("/proc/sys/kernel/pid_max") as f:
            pid_limit = min(pid_limit, int(f.read().strip()))
    except OSError:
        pass

    proc_view = _proc_pids()
    ps_view = _ps_pids()
    probe_view = _probe_pids(pid_limit)

    # Alive but absent from /proc -> /proc listing may be hooked
    for pid in sorted(probe_view - proc_view):
        if _alive(pid) and not os.path.exists(f"/proc/{pid}"):
            findings.append({
                "module": "hidden_process", "severity": "HIGH",
                "message": f"PID {pid} responds to signals but is hidden from /proc",
                "details": {"pid": pid},
            })

    # In /proc but not in ps -> ps binary / libc may be tampered with
    for pid in sorted(proc_view - ps_view):
        if os.path.exists(f"/proc/{pid}") and _alive(pid):
            findings.append({
                "module": "hidden_process", "severity": "MEDIUM",
                "message": f"PID {pid} is in /proc but missing from ps output",
                "details": {"pid": pid},
            })
    return findings
