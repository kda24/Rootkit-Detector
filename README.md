# Rootkit Detector

A lightweight, educational Linux rootkit detection tool written in Python.

## Features
- **Hidden process detection** – compares `/proc`, `ps`, and PID probing
- **Process analysis** – flags deleted binaries and execution from `/tmp`, `/dev/shm`
- **File integrity** – SHA-256 baseline of critical binaries and configs
- **Extra checks** – `/etc/ld.so.preload`, `LD_PRELOAD`, known rootkit kernel modules

## Project Structure
```
Rootkit-Detector/
├── main.py            # CLI entry point
├── detector.py        # Report generation
├── scanner.py         # Runs all checks
└── modules/
    ├── process_scan.py
    ├── file_integrity.py
    └── hidden_process.py
```

## Installation
```bash
git clone <your-repo-url>
cd Rootkit-Detector
pip install -r requirements.txt
```

## Usage
```bash
# 1. On a known-clean system, create a baseline
sudo python3 main.py --baseline

# 2. Run a scan
sudo python3 main.py

# JSON output / save to file
sudo python3 main.py --json --output report.json
```
Exit code is `1` if any HIGH severity finding exists, otherwise `0`.

## Limitations
This is a user-space detector for learning purposes. A kernel-level rootkit can
subvert every check here. For serious investigations, use `rkhunter`, `chkrootkit`,
or analyse the machine offline from trusted media.

## License
MIT
