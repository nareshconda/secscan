# secscan — Homelab & Server Security, Config & CVE Scanner

[![ci](https://github.com/nareshconda/secscan/actions/workflows/ci.yml/badge.svg)](https://github.com/nareshconda/secscan/actions/workflows/ci.yml)

A lightweight, read-only CLI security and vulnerability auditing tool for homelabs and self-hosted servers. Scan **your local machine**, **one or more remote servers over SSH**, or **an entire multi-node fleet at once**, and get a clean, color-coded **PDF report with remediation commands** saved straight to your `~/Desktop/`.

## Features

- **Single-Host or Multi-Node SSH Scanning:** Scan localhost, `user@server` (`:port` supported), or combine multiple Linux + macOS nodes into one executive PDF report.
- **Smart Password Progression:**
  - Uses SSH keys silently when available; otherwise prompts **once** per host via OpenSSH `ControlMaster` multiplexing (no `sshpass` or remote agent installation required).
  - Prompts for `sudo` only when reaching privileged host checks (`sshd -T`, firewall state, fresh `apt` security index) — or press **Enter** to skip root-only checks gracefully. Passwords are piped in-memory over stdin and are **never** written to disk, CLI arguments, or logs.
- **6-Layer Defensive Audit:**
  1. **OS & Resource Health:** Linux (`Debian`, `Ubuntu`, `Raspberry Pi OS`, `Alpine`, `Fedora/RHEL/Rocky`, `Arch`) and `macOS` (`SIP`, `Gatekeeper`, `FileVault`, `Application Firewall`, `Homebrew`), RAM/swap pressure, and disk saturation warnings.
  2. **SSH & File Hygiene:** `$HOME`, `~/.ssh`, `authorized_keys` permissions, `sshd` configuration (`PermitRootLogin`, `PermitEmptyPasswords`, `PasswordAuthentication`), and host firewall status (`ufw`, `firewalld`, `iptables`, `socketfilterfw`).
  3. **Services & Open Ports:** Failed `systemd` units and wildcard (`0.0.0.0` / `*` / `[::]`) TCP/UDP listening ports, flagging exposed databases (`Redis`, `PostgreSQL`, `MySQL`, `MongoDB`), unencrypted Docker sockets (`:2375`), `Telnet`, and unauthenticated `Ollama` (`:11434`).
  4. **Docker & Podman Deep Inspection:** Crash-looping containers, `privileged: true`, read-write `/var/run/docker.sock` or `/` bind mounts, stale container images (`>150` days), End-of-Life container OS/Node.js runtimes, Mosquitto `allow_anonymous true`, and world-readable `.env` / `docker-compose.yml` / `credentials.json` files.
  5. **Kubernetes (`k8s` / `k3s` / `MicroK8s`):** Node/kubelet versions, `CrashLoopBackOff` pods, `privileged` workload containers, and `hostNetwork` exposure.
  6. **Live CVE Vulnerability Scanning (`OSV.dev`):** Extracts host `dpkg`/`apk` source packages, Python virtual environments, and running container `Debian`/`Ubuntu`/`Alpine`, `PyPI`, and `npm` dependencies, batch-queries the public [OSV.dev API](https://osv.dev/), and pairs top CVEs with concrete upgrade targets.

---

## Quick Start

### 1. Clone & Install
Creates a dedicated `.venv` virtual environment and installs `reportlab` (the only Python dependency):

```bash
git clone https://github.com/nareshconda/secscan.git
cd secscan
./install.sh
```

### 2. Run Interactive Scan
Always launch via `./run.sh` so it runs inside `.venv`:

```bash
./run.sh
```

You will be prompted to pick:
1. `[1]` **This system only (local)**
2. `[2]` **Remote SSH server(s)** *(e.g. `pi@192.168.1.50, admin@192.168.1.60:2222`)*
3. `[3]` **BOTH this system + remote SSH server(s)** in one combined PDF

When finished, the PDF report is saved automatically to:
```text
~/Desktop/Security_CVE_Audit_Report_YYYY-MM-DD_HHMMSS.pdf
```

---

## Non-Interactive / Scripted CLI Usage

`./run.sh` also accepts standard CLI flags:

```bash
# Scan local machine only without sudo prompt
./run.sh --local --no-sudo

# Scan local + two remote SSH hosts and save to a custom path
./run.sh --local --ssh user@192.168.1.10 user@192.168.1.20 -o ~/Desktop/homelab_audit.pdf
```

### Optional Global Command (`secscan`)
To run `secscan` from any directory while still executing inside `.venv`:

```bash
mkdir -p ~/.local/bin
ln -sf "$(pwd)/run.sh" ~/.local/bin/secscan
```

---

## Requirements

- **Host running the scan:** Linux or macOS, `bash`, `python3` (`>= 3.9` with `venv`), `ssh` client, internet access to `https://api.osv.dev` for CVE lookups.
- **Target servers:** Standard SSH access (zero agents installed on remote servers).

## Safety & Privacy

- **100% Read-Only:** Never modifies packages, containers, firewall rules, or configs on scanned hosts.
- **No Credential Storage:** SSH connections use native OpenSSH `ControlMaster` sockets cleaned up on exit; `sudo` passwords live only in process memory for that host's checks.
- **Public Package Metadata Only:** Only `(ecosystem, package_name, version)` tuples are sent to Google's open-source [OSV.dev](https://osv.dev/) database — hostnames, IPs, and files never leave your machine.

## Legal

Only scan machines you own or have permission to audit.

## License

[MIT](LICENSE) © 2026 Naresh Conda
