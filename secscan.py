#!/usr/bin/env python3
"""
secscan.py — Homelab & Server Security, Configuration & CVE Vulnerability Scanner
=================================================================================
Read-only defensive security, configuration, container (Docker/Podman),
Kubernetes (k8s/k3s/MicroK8s), service, open-port, and live OSV.dev CVE scanner.

Supports scanning:
  [1] The local machine alone
  [2] One or more remote servers over SSH (user@host[:port])
  [3] Both local + remote servers into a single combined PDF report on ~/Desktop/

Copyright (c) 2026 Naresh Conda. Released under the MIT License (see LICENSE).
https://github.com/nareshconda/secscan
"""

from __future__ import annotations

import argparse
import atexit
import base64
import concurrent.futures
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        HRFlowable,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
except ImportError:
    sys.stderr.write(
        "\n[!] Missing Python dependency 'reportlab' in the active interpreter.\n"
        "    Please run './install.sh' once, and always launch via './run.sh'.\n\n"
    )
    sys.exit(1)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    detail: str
    remediation: str


@dataclass
class PortEntry:
    proto: str
    bind: str
    port: int
    process: str
    wildcard: bool


@dataclass
class ContainerSummary:
    name: str
    image: str
    status: str
    restarts: int
    privileged: bool
    net_mode: str
    user: str
    age_days: int
    base_os: str = ""


@dataclass
class CveSummaryGroup:
    component: str
    ecosystem: str
    scanned_count: int
    vuln_pkg_count: int = 0
    advisory_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    top_items: List[Tuple[str, str, str, str, str]] = field(default_factory=list)


@dataclass
class HostReport:
    target_label: str
    is_local: bool
    reachable: bool = True
    error: str = ""
    hostname: str = ""
    os_name: str = ""
    kernel: str = ""
    arch: str = ""
    uptime: str = ""
    ram_summary: str = ""
    disk_summary: str = ""
    k8s_summary: str = "Not installed"
    docker_summary: str = "Not installed"
    findings: List[Finding] = field(default_factory=list)
    ports: List[PortEntry] = field(default_factory=list)
    containers: List[ContainerSummary] = field(default_factory=list)
    cve_groups: List[CveSummaryGroup] = field(default_factory=list)

    def count_by_sev(self, sev: str) -> int:
        return sum(1 for f in self.findings if f.severity == sev)

    def total_crit_high_cves(self) -> Tuple[int, int]:
        c = sum(g.critical_count for g in self.cve_groups)
        h = sum(g.high_count for g in self.cve_groups)
        return c, h

    def risk_rating(self) -> str:
        c_cve, h_cve = self.total_crit_high_cves()
        if self.count_by_sev("CRITICAL") > 0 or c_cve > 0:
            return "HIGH / CRITICAL"
        if self.count_by_sev("HIGH") > 0 or h_cve > 3:
            return "HIGH"
        if self.count_by_sev("MEDIUM") > 0 or h_cve > 0:
            return "MODERATE"
        return "LOW"


# ---------------------------------------------------------------------------
# Local & Multiplexed SSH Runner + On-Demand Sudo Handling
# ---------------------------------------------------------------------------
STD_PATH_EXPORT = 'export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.orbstack/bin:/snap/bin:/usr/sbin:/sbin:$PATH"; '


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


class TargetRunner:
    def __init__(self, target: str, is_local: bool = False, ask_sudo: bool = True):
        self.raw_target = target
        self.is_local = is_local
        self.ask_sudo = ask_sudo
        self.user: Optional[str] = None
        self.host: str = "localhost"
        self.port: int = 22
        self.ctl_path: Optional[str] = None
        self._sudo_pw: Optional[str] = None
        self._sudo_checked: bool = False
        self._sudo_available: bool = False

        if not is_local:
            self._parse_ssh_target(target)

    def _parse_ssh_target(self, spec: str) -> None:
        spec = spec.strip()
        if "@" in spec:
            self.user, hostpart = spec.split("@", 1)
        else:
            self.user = getpass.getuser()
            hostpart = spec
        if ":" in hostpart and not hostpart.startswith("["):
            h, p = hostpart.rsplit(":", 1)
            if p.isdigit():
                self.host = h
                self.port = int(p)
                return
        self.host = hostpart

    @property
    def ssh_dest(self) -> str:
        return f"{self.user}@{self.host}" if self.user else self.host

    @property
    def display_name(self) -> str:
        if self.is_local:
            return f"Local ({socket.gethostname()})"
        return f"{self.ssh_dest}" + (f":{self.port}" if self.port != 22 else "")

    def connect(self) -> bool:
        if self.is_local:
            return True

        digest = hashlib.sha1(f"{self.ssh_dest}:{self.port}:{os.getpid()}".encode()).hexdigest()[:10]
        self.ctl_path = f"/tmp/secscan-cm-{digest}"
        atexit.register(self.close)

        base_opts = [
            "-p", str(self.port),
            "-o", "ControlMaster=auto",
            "-o", "ControlPersist=10m",
            "-o", f"ControlPath={self.ctl_path}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=10",
        ]

        res = subprocess.run(
            ["ssh", *base_opts, "-MNf", "-o", "BatchMode=yes", self.ssh_dest],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode == 0:
            print(f"  [+] Connected to {self.display_name} using SSH key.")
            return True

        print(f"  [*] SSH key not configured for {self.display_name} — enter SSH password when prompted:")
        res_interactive = subprocess.run(["ssh", *base_opts, "-MNf", self.ssh_dest])
        if res_interactive.returncode == 0:
            print(f"  [+] SSH session established to {self.display_name}.")
            return True

        print(f"  [!] Failed to connect to {self.display_name} over SSH.")
        return False

    def close(self) -> None:
        if self.ctl_path and os.path.exists(self.ctl_path):
            subprocess.run(
                ["ssh", "-o", f"ControlPath={self.ctl_path}", "-O", "exit", self.ssh_dest],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                os.unlink(self.ctl_path)
            except OSError:
                pass
        self._sudo_pw = None

    def run(self, script: str, timeout: int = 45, stdin_data: Optional[bytes] = None) -> Tuple[int, str]:
        full_cmd = STD_PATH_EXPORT + script
        try:
            if self.is_local:
                p = subprocess.run(
                    ["bash", "-c", full_cmd],
                    input=stdin_data,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                )
            else:
                ssh_cmd = [
                    "ssh",
                    "-p", str(self.port),
                    "-o", f"ControlPath={self.ctl_path}",
                    "-o", "BatchMode=yes",
                    self.ssh_dest,
                    f"sh -c {sh_quote(full_cmd)}",
                ]
                p = subprocess.run(
                    ssh_cmd,
                    input=stdin_data,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                )
            return p.returncode, p.stdout.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return 124, "TIMEOUT"
        except Exception as exc:
            return 1, f"ERROR: {exc}"

    def ensure_sudo(self) -> bool:
        if self._sudo_checked:
            return self._sudo_available
        self._sudo_checked = True

        rc, out = self.run("id -u")
        if rc == 0 and out.strip() == "0":
            self._sudo_available = True
            return True

        rc, _ = self.run("sudo -n true 2>/dev/null")
        if rc == 0:
            self._sudo_available = True
            return True

        if not self.ask_sudo or not sys.stdin.isatty():
            self._sudo_available = False
            return False

        print(f"\n  [?] Privileged checks (sshd config, firewall state, fresh security update check) on {self.display_name}:")
        for attempt in range(2):
            try:
                pw = getpass.getpass(f"      Enter sudo password for {self.display_name} (or press Enter to skip): ")
            except EOFError:
                pw = ""
            if not pw:
                print("      -> Skipping root-only checks (continuing with standard user checks).")
                self._sudo_available = False
                return False
            rc, _ = self.run("sudo -S -k -p '' true 2>/dev/null", stdin_data=(pw + "\n").encode())
            if rc == 0:
                self._sudo_pw = pw
                self._sudo_available = True
                print("      -> Sudo verified.")
                return True
            print("      [!] Incorrect sudo password." + (" Try again or press Enter to skip." if attempt == 0 else ""))

        self._sudo_available = False
        return False

    def run_sudo(self, script: str, timeout: int = 60) -> Tuple[int, str]:
        if not self.ensure_sudo():
            return 1, "SUDO_UNAVAILABLE"
        rc_id, out_id = self.run("id -u")
        if rc_id == 0 and out_id.strip() == "0":
            return self.run(script, timeout=timeout)
        if self._sudo_pw is None:
            return self.run(f"sudo -n sh -c {sh_quote(STD_PATH_EXPORT + script)}", timeout=timeout)
        wrapped = f"sudo -S -p '' sh -c {sh_quote(STD_PATH_EXPORT + script)}"
        return self.run(wrapped, timeout=timeout, stdin_data=(self._sudo_pw + "\n").encode())


# ---------------------------------------------------------------------------
# Security & Configuration Audit Checks
# ---------------------------------------------------------------------------
RISKY_PORTS: Dict[int, Tuple[str, str, str]] = {
    21: ("HIGH", "Unencrypted FTP Server (:21)", "Disable FTP and use SFTP over SSH (:22) instead."),
    23: ("CRITICAL", "Unencrypted Telnet Server (:23)", "Disable telnetd immediately and use SSH."),
    2375: ("CRITICAL", "Unauthenticated Docker TCP Socket (:2375)", "Never bind Docker daemon TCP :2375 without mTLS; bind to unix:///var/run/docker.sock."),
    6379: ("HIGH", "Redis Exposed on All Interfaces (:6379)", "Bind Redis to 127.0.0.1 (--bind 127.0.0.1) or keep internal to Docker Compose network and set requirepass."),
    5432: ("MEDIUM", "PostgreSQL Exposed on All Interfaces (:5432)", "Restrict port mapping to 127.0.0.1:5432:5432 unless remote nodes require direct DB access."),
    3306: ("MEDIUM", "MySQL/MariaDB Exposed on All Interfaces (:3306)", "Restrict port mapping to 127.0.0.1:3306:3306 or internal Docker network."),
    27017: ("HIGH", "MongoDB Exposed on All Interfaces (:27017)", "Bind MongoDB to 127.0.0.1 and enforce authentication."),
    11434: ("MEDIUM", "Ollama LLM API Exposed on Wildcard (:11434)", "Any LAN client can invoke or pull models without auth. If only local apps need it, set OLLAMA_HOST=127.0.0.1:11434; otherwise restrict via firewall."),
}


def scan_host(runner: TargetRunner, cve_collector: List[Tuple[str, str, str, str, str]]) -> HostReport:
    rep = HostReport(target_label=runner.display_name, is_local=runner.is_local)
    print("\n" + "=" * 70)
    print(f"Scanning Target: {runner.display_name}")
    print("=" * 70)

    if not runner.connect():
        rep.reachable = False
        rep.error = "SSH connection failed"
        rep.findings.append(
            Finding("HIGH", "Connectivity", "Unable to reach target over SSH",
                    f"Connection to {runner.display_name} failed.",
                    "Verify IP/hostname, SSH service status, port, and credentials.")
        )
        return rep

    try:
        # [1/6] System, OS, Memory & Disk Health
        print("  [1/6] Inspecting OS, kernel, memory/swap, and disk capacity...")
        _, sys_raw = runner.run(
            'echo "HOST=$(hostname)"; '
            'echo "UNAME=$(uname -s)|$(uname -r)|$(uname -m)"; '
            'if [ -f /etc/os-release ]; then . /etc/os-release; echo "OS=${PRETTY_NAME:-$NAME}|$ID|${VERSION_ID:-}"; '
            'elif command -v sw_vers >/dev/null 2>&1; then echo "OS=$(sw_vers -productName) $(sw_vers -productVersion)|macos|$(sw_vers -productVersion)"; fi; '
            'echo "UPTIME=$(uptime | sed "s/^ *//")"; '
            'echo "===MEM==="; free -m 2>/dev/null || vm_stat 2>/dev/null; sysctl hw.memsize 2>/dev/null || true; '
            'echo "===DISK==="; df -P -h 2>/dev/null'
        )
        os_id, os_ver, mem_part, disk_part = "", "", "", ""
        if "===MEM===" in sys_raw and "===DISK===" in sys_raw:
            hdr_part, rest = sys_raw.split("===MEM===", 1)
            mem_part, disk_part = rest.split("===DISK===", 1)
        else:
            hdr_part = sys_raw

        for line in hdr_part.splitlines():
            if line.startswith("HOST="):
                rep.hostname = line.split("=", 1)[1].strip()
            elif line.startswith("UNAME="):
                parts = line.split("=", 1)[1].split("|")
                if len(parts) >= 3:
                    rep.kernel, rep.arch = parts[1].strip(), parts[2].strip()
            elif line.startswith("OS="):
                parts = line.split("=", 1)[1].split("|")
                rep.os_name = parts[0].strip()
                if len(parts) >= 3:
                    os_id, os_ver = parts[1].strip().lower(), parts[2].strip()
            elif line.startswith("UPTIME="):
                rep.uptime = line.split("=", 1)[1].strip()

        if "Mem:" in mem_part:
            for ml in mem_part.splitlines():
                if ml.startswith("Mem:"):
                    cols = ml.split()
                    tot_m, used_m = int(cols[1]), int(cols[2])
                    avail_m = int(cols[6]) if len(cols) > 6 else (tot_m - used_m)
                    rep.ram_summary = f"{used_m} MiB / {tot_m} MiB used ({avail_m} MiB avail)"
                    if avail_m < max(64, int(tot_m * 0.08)):
                        rep.findings.append(
                            Finding("MEDIUM", "Resources", "Low available system memory",
                                    f"Only {avail_m} MiB of {tot_m} MiB RAM is currently available.",
                                    "Audit memory-heavy containers/processes or add swap/limits to avoid OOM kills.")
                        )
                elif ml.startswith("Swap:"):
                    cols = ml.split()
                    sw_tot, sw_used = int(cols[1]), int(cols[2])
                    if sw_tot > 0:
                        rep.ram_summary += f" | Swap: {sw_used}/{sw_tot} MiB"
        elif "hw.memsize" in mem_part:
            m_sz = re.search(r"hw\.memsize:\s*(\d+)", mem_part)
            if m_sz:
                tot_gib = int(m_sz.group(1)) / (1024 ** 3)
                pg_act = re.search(r"Pages active:\s*(\d+)", mem_part)
                pg_wir = re.search(r"Pages wired down:\s*(\d+)", mem_part)
                used_gib = ((int(pg_act.group(1)) if pg_act else 0) + (int(pg_wir.group(1)) if pg_wir else 0)) * 16384 / (1024 ** 3)
                rep.ram_summary = f"{used_gib:.1f} GiB / {tot_gib:.1f} GiB Unified Memory active+wired"

        disk_summaries = []
        for dl in disk_part.splitlines()[1:]:
            cols = dl.split()
            if len(cols) < 6:
                continue
            fs, size, used, avail, pct_s, mnt = cols[0], cols[1], cols[2], cols[3], cols[4], cols[5]
            if mnt in ("/", "/System/Volumes/Data") or mnt.startswith(("/Volumes/", "/media/", "/mnt/")):
                if mnt in ("/", "/System/Volumes/Data"):
                    disk_summaries.append(f"{mnt}: {used}/{size} ({pct_s} full, {avail} free)")
                pct_m = re.match(r"(\d+)%", pct_s)
                if pct_m:
                    pct = int(pct_m.group(1))
                    if pct >= 90 and not fs.startswith(("/dev/loop", "efivarfs", "tmpfs")):
                        sev = "HIGH" if pct >= 95 else "MEDIUM"
                        rep.findings.append(
                            Finding(sev, "Resources", f"Disk volume '{mnt}' is {pct}% full ({avail} free)",
                                    f"Filesystem {fs} mounted on {mnt} has {used} used of {size}.",
                                    "Prune unused images (`docker image prune -a`), old logs/backups, or package caches (`sudo apt clean` / `brew cleanup`).")
                        )
        rep.disk_summary = "; ".join(disk_summaries[:2]) or "OK"

        # [2/6] SSH, Permissions, Firewall & Pending OS Updates
        print("  [2/6] Auditing SSH posture, file permissions, firewall, and OS security updates...")
        _, perm_raw = runner.run(
            'stat -c "%a %n" "$HOME" "$HOME/.ssh" "$HOME/.ssh/authorized_keys" 2>/dev/null || '
            'stat -f "%Lp %N" "$HOME" "$HOME/.ssh" "$HOME/.ssh/authorized_keys" 2>/dev/null || true'
        )
        perm_lines = [p.strip() for p in perm_raw.splitlines() if p.strip()]
        home_path_check = perm_lines[0].split(" ", 1)[1] if perm_lines and " " in perm_lines[0] else ""
        for pl in perm_lines:
            parts = pl.split(" ", 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            mode_s, path_s = parts[0], parts[1]
            mode_num = int(mode_s, 8)
            if path_s.endswith("/.ssh") and (mode_num & 0o077):
                rep.findings.append(
                    Finding("HIGH", "SSH", f"Insecure ~/.ssh directory permissions ({mode_s})",
                            f"{path_s} has mode {mode_s}; OpenSSH may reject key auth or expose keys to local users.",
                            f"Run: chmod 700 {sh_quote(path_s)}")
                )
            elif path_s.endswith("authorized_keys") and (mode_num & 0o077):
                rep.findings.append(
                    Finding("HIGH", "SSH", f"Overly permissive authorized_keys ({mode_s})",
                            f"{path_s} has mode {mode_s} (readable/writable by group or others).",
                            f"Run: chmod 600 {sh_quote(path_s)}")
                )
            elif path_s == home_path_check and (mode_num & 0o022):
                rep.findings.append(
                    Finding("HIGH", "OS", f"Home directory is group/world-writable ({mode_s})",
                            f"{path_s} has mode {mode_s}, allowing other local UIDs to tamper with dotfiles or SSH paths.",
                            f"Run: chmod 755 {sh_quote(path_s)}")
                )

        has_sudo = runner.ensure_sudo()

        if os_id == "macos":
            _, mac_sec = runner.run(
                'echo "SIP=$(csrutil status 2>&1)"; '
                'echo "GK=$(spctl --status 2>&1)"; '
                'echo "FV=$(fdesetup status 2>&1)"; '
                'echo "FW=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>&1)"; '
                'echo "===BREW==="; brew outdated 2>/dev/null || true'
            )
            mac_hdr, brew_out = (mac_sec.split("===BREW===", 1) + [""])[:2]
            if "system integrity protection status: disabled" in mac_hdr.lower():
                rep.findings.append(
                    Finding("HIGH", "OS", "macOS System Integrity Protection (SIP) is disabled",
                            mac_hdr.splitlines()[0], "Re-enable SIP from macOS Recovery (`csrutil enable`).")
                )
            if "filevault is off" in mac_hdr.lower():
                rep.findings.append(
                    Finding("MEDIUM", "OS", "macOS FileVault full-disk encryption is OFF",
                            "Disk is not encrypted at rest (`fdesetup status` reports Off).",
                            "Enable FileVault in System Settings -> Privacy & Security -> FileVault (save recovery key).")
                )
            if "firewall is disabled" in mac_hdr.lower():
                rep.findings.append(
                    Finding("LOW", "Network", "macOS Application Firewall is disabled",
                            "socketfilterfw reports State = 0 (disabled).",
                            "Enable via: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on")
                )
            brew_pkgs = [b.strip() for b in brew_out.splitlines() if b.strip()]
            if brew_pkgs:
                rep.findings.append(
                    Finding("MEDIUM", "OS", f"{len(brew_pkgs)} outdated Homebrew package(s) on macOS",
                            f"Outdated formulae/casks: {', '.join(brew_pkgs[:12])}" + ("..." if len(brew_pkgs) > 12 else ""),
                            "Run: brew update && brew upgrade && brew cleanup")
                )
        else:
            if has_sudo:
                _, sshd_out = runner.run_sudo("sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding) ' || true")
                _, fw_out = runner.run_sudo(
                    "if command -v ufw >/dev/null 2>&1; then ufw status; "
                    "elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state; "
                    "else iptables -S INPUT 2>/dev/null | head -n 10; fi"
                )
                if os_id in ("debian", "ubuntu", "raspbian", "pop", "linuxmint", "kali"):
                    runner.run_sudo("apt-get update -qq 2>/dev/null || true", timeout=90)
            else:
                _, sshd_out = runner.run("grep -Ei '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|X11Forwarding)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true")
                fw_out = "SUDO_SKIPPED"

            sshd_low = sshd_out.lower()
            if re.search(r"permitemptypasswords\s+yes", sshd_low):
                rep.findings.append(
                    Finding("CRITICAL", "SSH", "SSHD allows empty passwords (PermitEmptyPasswords yes)",
                            "Accounts without passwords can log in over SSH.",
                            "Set `PermitEmptyPasswords no` in `/etc/ssh/sshd_config` and run `sudo systemctl reload ssh`.")
                )
            if re.search(r"permitrootlogin\s+yes", sshd_low):
                rep.findings.append(
                    Finding("HIGH", "SSH", "SSHD allows direct root password login (PermitRootLogin yes)",
                            "Root account is directly exposed to SSH password brute-force.",
                            "Set `PermitRootLogin prohibit-password` (or `no`) in `/etc/ssh/sshd_config` and reload `ssh`.")
                )
            if re.search(r"passwordauthentication\s+yes", sshd_low):
                rep.findings.append(
                    Finding("LOW", "SSH", "SSHD allows password authentication",
                            "PasswordAuthentication is enabled alongside SSH keys.",
                            "Once SSH keys are verified on all admin devices, consider setting `PasswordAuthentication no` in `/etc/ssh/sshd_config`.")
                )
            if "status: inactive" in fw_out.lower():
                rep.findings.append(
                    Finding("LOW", "Network", "Host firewall (UFW) is inactive",
                            "UFW is installed on the host but currently inactive.",
                            "Allow required SSH/service ports first, then enable (`sudo ufw allow 22/tcp && sudo ufw enable`).")
                )

            if os_id in ("debian", "ubuntu", "raspbian", "pop", "linuxmint", "kali"):
                _, apt_out = runner.run("apt list --upgradable 2>/dev/null | grep '/' || true")
                upg_lines = [l.strip() for l in apt_out.splitlines() if "/" in l]
                sec_lines = [l for l in upg_lines if "security" in l]
                if upg_lines:
                    sev = "HIGH" if len(sec_lines) >= 5 else ("MEDIUM" if sec_lines else "LOW")
                    sample_names = [l.split("/")[0] for l in (sec_lines or upg_lines)[:12]]
                    note_stale = "" if has_sudo else " (cached apt index; run with sudo to refresh)"
                    rep.findings.append(
                        Finding(sev, "OS",
                                f"{len(upg_lines)} pending apt package update(s) ({len(sec_lines)} security){note_stale}",
                                f"Packages include: {', '.join(sample_names)}" + ("..." if len(upg_lines) > 12 else ""),
                                "Run: sudo apt update && sudo apt full-upgrade -y && sudo apt autoremove -y")
                    )
            elif os_id in ("fedora", "rhel", "rocky", "almalinux", "centos"):
                _, dnf_out = runner.run("dnf check-update -q 2>/dev/null || true")
                dnf_pkgs = [l.split()[0] for l in dnf_out.splitlines() if l.strip() and len(l.split()) >= 3]
                if dnf_pkgs:
                    rep.findings.append(
                        Finding("MEDIUM", "OS", f"{len(dnf_pkgs)} pending dnf package update(s)",
                                f"Packages include: {', '.join(dnf_pkgs[:12])}",
                                "Run: sudo dnf upgrade --refresh -y")
                    )
            elif os_id in ("arch", "manjaro", "endeavouros", "cachyos"):
                _, pac_out = runner.run("pacman -Qu 2>/dev/null || true")
                pac_pkgs = [l.split()[0] for l in pac_out.splitlines() if l.strip()]
                if pac_pkgs:
                    rep.findings.append(
                        Finding("MEDIUM", "OS", f"{len(pac_pkgs)} pending pacman package update(s)",
                                f"Packages include: {', '.join(pac_pkgs[:12])}",
                                "Run: sudo pacman -Syu")
                    )

        # [3/6] System Services & Open Listening Ports
        print("  [3/6] Checking system services and open listening TCP/UDP ports...")
        if os_id != "macos":
            _, failed_units = runner.run("systemctl --failed --no-legend --plain 2>/dev/null || true")
            failed_list = [l.split()[0] for l in failed_units.splitlines() if l.strip() and ".service" in l]
            if failed_list:
                rep.findings.append(
                    Finding("MEDIUM", "Services", f"{len(failed_list)} failed systemd service(s)",
                            f"Failed units: {', '.join(failed_list[:8])}",
                            f"Inspect logs with `sudo journalctl -u {failed_list[0]} -n 50` and fix or disable unused broken units.")
                )

        if os_id == "macos":
            _, port_raw = runner.run("lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null || true")
            seen_ports = set()
            for line in port_raw.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 9 or ":" not in cols[8]:
                    continue
                proc = cols[0]
                bind, p_str = cols[8].rsplit(":", 1)
                if not p_str.isdigit():
                    continue
                p_num = int(p_str)
                wild = bind in ("*", "0.0.0.0", "[::]")
                key = ("tcp", bind, p_num, proc)
                if key not in seen_ports:
                    seen_ports.add(key)
                    rep.ports.append(PortEntry("tcp", bind, p_num, proc, wild))
        else:
            _, port_raw = runner.run_sudo("ss -tulnp 2>/dev/null || ss -tuln") if has_sudo else runner.run("ss -tulnp 2>/dev/null || ss -tuln")
            seen_ports = set()
            for line in port_raw.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 5 or ":" not in cols[4]:
                    continue
                proto = cols[0].lower()
                bind, p_str = cols[4].rsplit(":", 1)
                bind = bind.split("%")[0]
                if not p_str.isdigit():
                    continue
                p_num = int(p_str)
                pm = re.search(r'users:\(\("([^"]+)"', line)
                proc = pm.group(1) if pm else "-"
                wild = bind in ("*", "0.0.0.0", "[::]", "")
                key = (proto, bind, p_num)
                if key not in seen_ports:
                    seen_ports.add(key)
                    rep.ports.append(PortEntry(proto, bind or "*", p_num, proc, wild))

        rep.ports.sort(key=lambda x: (x.port, x.proto))
        flagged_risky_ports = set()
        for pe in rep.ports:
            if pe.wildcard and pe.port in RISKY_PORTS and pe.port not in flagged_risky_ports:
                flagged_risky_ports.add(pe.port)
                sev, title, fix = RISKY_PORTS[pe.port]
                rep.findings.append(
                    Finding(sev, "Network", title,
                            f"Port {pe.port}/{pe.proto} is bound to wildcard '{pe.bind}' (process: {pe.process}).",
                            fix)
                )

        # [4/6] Docker / Podman Containers, Compose Hygiene & Secret Permissions
        print("  [4/6] Auditing containers, mounts, base OS lifecycle, and secret permissions...")
        _, rt_raw = runner.run(
            'if command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1; then echo "docker"; '
            'elif command -v podman >/dev/null 2>&1 && podman ps -q >/dev/null 2>&1; then echo "podman"; fi'
        )
        crt = rt_raw.strip().splitlines()[-1] if rt_raw.strip() else ""
        if not crt and has_sudo:
            _, rt_sudo = runner.run_sudo(
                'if command -v docker >/dev/null 2>&1 && docker ps -q >/dev/null 2>&1; then echo "sudo docker"; '
                'elif command -v podman >/dev/null 2>&1 && podman ps -q >/dev/null 2>&1; then echo "sudo podman"; fi'
            )
            crt = rt_sudo.strip().splitlines()[-1] if rt_sudo.strip() else ""

        if crt:
            run_rt = runner.run_sudo if crt.startswith("sudo ") else runner.run
            rt_bin = crt.replace("sudo ", "")
            _, dk_ids = run_rt(f"{rt_bin} ps -aq 2>/dev/null || true")
            container_ids = [c.strip() for c in dk_ids.splitlines() if c.strip()]
            if container_ids:
                _, insp_raw = run_rt(f"{rt_bin} inspect " + " ".join(sh_quote(i) for i in container_ids))
                try:
                    insp_list = json.loads(insp_raw)
                except Exception:
                    insp_list = []

                now_utc = dt.datetime.now(dt.timezone.utc)
                running_names: List[str] = []

                for c in insp_list:
                    cname = (c.get("Name") or "").lstrip("/")
                    cfg = c.get("Config") or {}
                    hcfg = c.get("HostConfig") or {}
                    st = c.get("State") or {}
                    image = cfg.get("Image") or ""
                    status = st.get("Status") or "unknown"
                    restarts = int(c.get("RestartCount") or 0)
                    priv = bool(hcfg.get("Privileged"))
                    net_mode = hcfg.get("NetworkMode") or "bridge"
                    cuser = cfg.get("User") or "root (default)"
                    binds = hcfg.get("Binds") or []

                    created_s = c.get("Created") or ""
                    age_days = 0
                    if created_s:
                        try:
                            c_dt = dt.datetime.fromisoformat(created_s.replace("Z", "+00:00"))
                            age_days = max(0, (now_utc - c_dt).days)
                        except Exception:
                            age_days = 0

                    cs = ContainerSummary(
                        name=cname, image=image, status=status, restarts=restarts,
                        privileged=priv, net_mode=net_mode, user=cuser, age_days=age_days
                    )
                    if status == "running":
                        running_names.append(cname)

                    if status == "restarting" or restarts >= 10:
                        rep.findings.append(
                            Finding("MEDIUM", "Containers", f"Container '{cname}' is crash-looping ({restarts} restarts, state={status})",
                                    f"Image '{image}' has restarted {restarts} times, wasting CPU, memory, and disk writes.",
                                    f"Inspect logs with `{rt_bin} logs --tail 50 {cname}` and fix upstream/port conflicts or stop the broken service.")
                        )
                    if priv:
                        rep.findings.append(
                            Finding("HIGH", "Containers", f"Container '{cname}' runs with privileged=true",
                                    f"Privileged mode grants '{cname}' full host kernel and device access (trivial container escape).",
                                    f"Remove `privileged: true` on '{cname}' and grant only minimal `cap_add` / `devices` entries.")
                        )
                    for b in binds:
                        if "/var/run/docker.sock" in b and not b.endswith(":ro"):
                            rep.findings.append(
                                Finding("HIGH", "Containers", f"Container '{cname}' mounts Docker socket read-write",
                                        f"Bind mount '{b}' gives root-equivalent control over the host Docker daemon.",
                                        "Use a read-only socket proxy (e.g. tecnativa/docker-socket-proxy) or mount `:ro` if write access is unnecessary.")
                            )
                        elif b.startswith("/:/") or b.startswith("/etc:"):
                            rep.findings.append(
                                Finding("HIGH", "Containers", f"Container '{cname}' mounts sensitive host root/etc path",
                                        f"Bind mount: {b}",
                                        "Restrict bind mounts to dedicated application data subdirectories with `:ro` where possible.")
                            )
                    if age_days > 150 and status == "running":
                        rep.findings.append(
                            Finding("MEDIUM", "Containers", f"Container '{cname}' is running a {age_days}-day-old image",
                                    f"Container '{cname}' ({image}) has not been recreated with fresh security patches in {age_days} days.",
                                    "Pull updated image and recreate (`docker compose pull && docker compose up -d && docker image prune -f`).")
                        )

                    rep.containers.append(cs)

                rep.docker_summary = f"{len(running_names)} running / {len(rep.containers)} total ({rt_bin})"

                if running_names:
                    c_map = {cs.name: cs for cs in rep.containers}
                    inner_probe = r'''
if [ -f /etc/alpine-release ]; then
  echo "ALPINE:$(cat /etc/alpine-release)"
  apk info -v 2>/dev/null
elif [ -f /etc/os-release ]; then
  . /etc/os-release
  echo "OSREL:$ID|$VERSION_ID"
  dpkg-query -W -f='DPKG:${source:Package}|${source:Version}\n' 2>/dev/null || true
fi
if command -v node >/dev/null 2>&1; then
  echo "NODE:$(node -v 2>/dev/null)"
  node -e 'const fs=require("fs"),p=require("path"),out=[],seen=new Set();for(const r of ["/app","/usr/src/app","/opt"]){const nm=p.join(r,"node_modules");if(!fs.existsSync(nm))continue;for(const e of fs.readdirSync(nm)){const l=e.startsWith("@")?fs.readdirSync(p.join(nm,e)).map(s=>e+"/"+s):[e];for(const k of l){try{const j=JSON.parse(fs.readFileSync(p.join(nm,k,"package.json"),"utf8"));if(j.name&&j.version&&!seen.has(j.name+"@"+j.version)){seen.add(j.name+"@"+j.version);out.push({name:j.name,version:j.version});}}catch(_){}}}}if(out.length)console.log("NPMJSON:"+JSON.stringify(out));' 2>/dev/null || true
fi
for py in /lsiopy/bin/python3 /opt/venv/bin/python3 /usr/local/bin/python3 python3; do
  if command -v "$py" >/dev/null 2>&1; then
    "$py" -c 'import importlib.metadata as m,json;print("PYJSON:"+json.dumps([{"name":d.metadata["Name"],"version":d.version}for d in m.distributions()if d.metadata.get("Name")]))' 2>/dev/null || true
    break
  fi
done
'''
                    b64_probe = base64.b64encode(inner_probe.encode()).decode()
                    probe_script = (
                        "for c in " + " ".join(sh_quote(n) for n in running_names) + "; do "
                        'echo "===CONT:$c==="; '
                        f'{rt_bin} exec "$c" sh -c "echo {b64_probe} | base64 -d | sh" 2>/dev/null || true; '
                        "done"
                    )
                    _, cont_probe = run_rt(probe_script, timeout=180)
                    cur_c: Optional[str] = None
                    cur_eco: Optional[str] = None
                    for line in cont_probe.splitlines():
                        if line.startswith("===CONT:") and line.endswith("==="):
                            cur_c, cur_eco = line[8:-3], None
                            continue
                        if not cur_c:
                            continue
                        if line.startswith("ALPINE:"):
                            aver = line.split(":", 1)[1].strip()
                            maj_min = ".".join(aver.split(".")[:2])
                            cur_eco = f"Alpine:v{maj_min}"
                            if cur_c in c_map:
                                c_map[cur_c].base_os = f"Alpine {aver}"
                            try:
                                amaj, amin = [int(x) for x in maj_min.split(".")]
                                if (amaj, amin) < (3, 20):
                                    rep.findings.append(
                                        Finding("HIGH", "Containers", f"Container '{cur_c}' uses End-of-Life Alpine Linux {aver}",
                                                f"Alpine {maj_min} is End-of-Life and no longer receives security advisories.",
                                                f"Upgrade '{cur_c}' to a newer upstream image or rebuild on Alpine >= 3.21.")
                                    )
                            except ValueError:
                                pass
                        elif line.startswith("OSREL:"):
                            cid_v = line.split(":", 1)[1].split("|")
                            cid = cid_v[0].strip().lower()
                            cver = cid_v[1].strip() if len(cid_v) > 1 else ""
                            if cur_c in c_map:
                                c_map[cur_c].base_os = f"{cid.capitalize()} {cver}".strip()
                            if cid == "debian" and cver.split(".")[0].isdigit():
                                dmaj = int(cver.split(".")[0])
                                cur_eco = f"Debian:{dmaj}"
                                if dmaj < 12:
                                    rep.findings.append(
                                        Finding("HIGH", "Containers", f"Container '{cur_c}' uses End-of-Life Debian {cver}",
                                                f"Debian {dmaj} inside '{cur_c}' is past standard support.",
                                                f"Update '{cur_c}' to an image based on Debian 12 (bookworm) or 13 (trixie).")
                                    )
                            elif cid == "ubuntu" and cver:
                                cur_eco = f"Ubuntu:{cver}"
                        elif line.startswith("NODE:"):
                            nver = line.split(":", 1)[1].strip().lstrip("v")
                            nmaj = int(nver.split(".")[0]) if nver and nver.split(".")[0].isdigit() else 99
                            if nmaj < 20:
                                rep.findings.append(
                                    Finding("MEDIUM", "Containers", f"Container '{cur_c}' runs End-of-Life Node.js v{nver}",
                                            f"Node.js v{nver} in '{cur_c}' no longer receives V8 or OpenSSL security fixes.",
                                            f"Upgrade '{cur_c}' to an image running active LTS Node.js (v20/v22+).")
                                )
                        elif line.startswith("DPKG:") and cur_eco:
                            sp_v = line[5:].split("|", 1)
                            if len(sp_v) == 2 and sp_v[0].strip() and sp_v[1].strip():
                                sname = sp_v[0].split()[0].strip()
                                cve_collector.append((rep.target_label, f"Container:{cur_c} ({cur_eco})", cur_eco, sname, sp_v[1].strip()))
                        elif line.startswith("PYJSON:"):
                            try:
                                for d in json.loads(line[7:]):
                                    if d.get("name") and d.get("version"):
                                        cve_collector.append((rep.target_label, f"Container:{cur_c} (PyPI)", "PyPI", str(d["name"]), str(d["version"])))
                            except Exception:
                                pass
                        elif line.startswith("NPMJSON:"):
                            try:
                                for d in json.loads(line[8:]):
                                    if d.get("name") and d.get("version"):
                                        cve_collector.append((rep.target_label, f"Container:{cur_c} (npm)", "npm", str(d["name"]), str(d["version"])))
                            except Exception:
                                pass
                        elif cur_eco and cur_eco.startswith("Alpine:"):
                            pm = re.match(r"^(.+)-([0-9][^-]*-r[0-9]+)$", line.strip())
                            if pm:
                                cve_collector.append((rep.target_label, f"Container:{cur_c} ({cur_eco})", cur_eco, pm.group(1), pm.group(2)))

        _, cfg_hygiene = runner.run(
            'find "$HOME" -maxdepth 4 -path "$HOME/.Trash" -prune -o -path "*/backups*" -prune -o '
            '\\( -name "docker-compose*.yml" -o -name "docker-compose*.yaml" '
            '-o -name ".env" -o -name "credentials.json" -o -name "mosquitto.conf" \\) -print 2>/dev/null | head -n 40 | '
            'while IFS= read -r f; do '
            '  p=$(stat -c "%a" "$f" 2>/dev/null || stat -f "%Lp" "$f" 2>/dev/null || echo ""); '
            '  has_sec=$(grep -Eic "(PASSWORD|SECRET|API_KEY|TOKEN)[[:space:]]*[:=][[:space:]]*[^[:space:]<]+" "$f" 2>/dev/null || true); '
            '  anon_mq=$(grep -Ec "^[[:space:]]*allow_anonymous[[:space:]]+true" "$f" 2>/dev/null || true); '
            '  echo "FILE|$p|$has_sec|$anon_mq|$f"; '
            'done'
        )
        for fl in cfg_hygiene.splitlines():
            if not fl.startswith("FILE|"):
                continue
            _, mode_s, has_sec_s, anon_s, fpath = fl.split("|", 4)
            if anon_s.strip().isdigit() and int(anon_s.strip()) > 0:
                rep.findings.append(
                    Finding("HIGH", "Services", f"Mosquitto MQTT allows unauthenticated connections ({fpath})",
                            f"`allow_anonymous true` is enabled in {fpath}, allowing any device on LAN/VPN to subscribe to `#` or publish MQTT commands.",
                            f"Set `allow_anonymous false` in {sh_quote(fpath)}, configure `password_file`, and restart Mosquitto.")
                )
            if mode_s.strip().isdigit():
                m_oct = int(mode_s.strip(), 8)
                is_cred_file = fpath.endswith((".env", "credentials.json")) or (has_sec_s.strip().isdigit() and int(has_sec_s.strip()) > 0)
                if is_cred_file and (m_oct & 0o044):
                    rep.findings.append(
                        Finding("MEDIUM", "Secrets", f"World/group-readable secret or compose file ({mode_s}): {os.path.basename(fpath)}",
                                f"{fpath} has mode {mode_s} and contains credentials/tokens.",
                                f"Lock down permissions: chmod 600 {sh_quote(fpath)}")
                    )

        # [5/6] Kubernetes / k3s / MicroK8s Cluster Audit
        print("  [5/6] Auditing Kubernetes / k3s pods and cluster security (if present)...")
        k8s_cmd = (
            'if [ -f "$HOME/.kube/config" ]; then export KUBECONFIG="$HOME/.kube/config"; fi; '
            'if command -v kubectl >/dev/null 2>&1; then kubectl get nodes -o json 2>/dev/null; '
            'elif command -v microk8s >/dev/null 2>&1; then microk8s kubectl get nodes -o json 2>/dev/null; fi'
        )
        rc_k8s, k8s_nodes_raw = runner.run(k8s_cmd)
        used_sudo_k8s = False
        if (rc_k8s != 0 or '"items"' not in k8s_nodes_raw) and has_sudo:
            rc_k8s, k8s_nodes_raw = runner.run_sudo(
                "kubectl get nodes -o json 2>/dev/null || k3s kubectl get nodes -o json 2>/dev/null || microk8s kubectl get nodes -o json 2>/dev/null || true"
            )
            used_sudo_k8s = True

        if rc_k8s == 0 and '"items"' in k8s_nodes_raw:
            try:
                nd = json.loads(k8s_nodes_raw).get("items", [])
            except Exception:
                nd = []
            if nd:
                kver = nd[0].get("status", {}).get("nodeInfo", {}).get("kubeletVersion", "unknown")
                if used_sudo_k8s:
                    _, pods_raw = runner.run_sudo("kubectl get pods -A -o json 2>/dev/null || k3s kubectl get pods -A -o json 2>/dev/null || microk8s kubectl get pods -A -o json 2>/dev/null")
                else:
                    _, pods_raw = runner.run('export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"; kubectl get pods -A -o json 2>/dev/null || microk8s kubectl get pods -A -o json 2>/dev/null')
                try:
                    pods = json.loads(pods_raw).get("items", [])
                except Exception:
                    pods = []

                rep.k8s_summary = f"{len(nd)} node(s) ({kver}), {len(pods)} pod(s)"
                priv_pods, hostnet_pods, crash_pods = [], [], []
                sys_ns = {"kube-system", "kube-public", "kube-node-lease"}

                for pod in pods:
                    meta = pod.get("metadata") or {}
                    pns, pname = meta.get("namespace", "default"), meta.get("name", "pod")
                    spec = pod.get("spec") or {}
                    status = pod.get("status") or {}

                    for cs in status.get("containerStatuses") or []:
                        wt = (cs.get("state") or {}).get("waiting") or {}
                        if wt.get("reason") in ("CrashLoopBackOff", "ErrImagePull", "ImagePullBackOff"):
                            crash_pods.append(f"{pns}/{pname} ({wt.get('reason')})")

                    if pns in sys_ns:
                        continue
                    if spec.get("hostNetwork"):
                        hostnet_pods.append(f"{pns}/{pname}")
                    for cnt in spec.get("containers") or []:
                        if (cnt.get("securityContext") or {}).get("privileged"):
                            priv_pods.append(f"{pns}/{pname}:{cnt.get('name')}")

                if crash_pods:
                    rep.findings.append(
                        Finding("MEDIUM", "Kubernetes", f"{len(crash_pods)} Kubernetes pod(s) failing / CrashLoopBackOff",
                                f"Failing pods: {', '.join(crash_pods[:6])}",
                                "Inspect pod events and logs with `kubectl describe pod -n <ns> <pod>` and `kubectl logs -n <ns> <pod>`.")
                    )
                if priv_pods:
                    rep.findings.append(
                        Finding("HIGH", "Kubernetes", f"{len(priv_pods)} non-system pod container(s) run privileged=true",
                                f"Privileged workload containers: {', '.join(priv_pods[:6])}",
                                "Drop `securityContext.privileged: true` and scope capabilities or device plugins instead.")
                    )
                if hostnet_pods:
                    rep.findings.append(
                        Finding("LOW", "Kubernetes", f"{len(hostnet_pods)} workload pod(s) use hostNetwork=true",
                                f"Pods sharing node network namespace: {', '.join(hostnet_pods[:6])} (often intentional for Home Assistant/mDNS, but bypasses NetworkPolicies).",
                                "Keep `hostNetwork: true` only on pods requiring L2 broadcast/mDNS/BLE; isolate regular web workloads behind ClusterIP + Ingress.")
                    )

        # [6/6] Host OS & Python venv Package Manifests for OSV CVE Scan
        print("  [6/6] Collecting host OS and Python virtualenv package manifests for CVE analysis...")
        if os_id in ("debian", "ubuntu", "raspbian"):
            eco_prefix = "Debian" if os_id in ("debian", "raspbian") else "Ubuntu"
            ver_tag = os_ver.split(".")[0] if eco_prefix == "Debian" else os_ver
            host_eco = f"{eco_prefix}:{ver_tag}" if ver_tag else ""
            if host_eco:
                _, dpkg_src = runner.run(r"dpkg-query -W -f='${source:Package}|${source:Version}\n' 2>/dev/null || true")
                seen_src = set()
                for l in dpkg_src.splitlines():
                    if "|" in l:
                        s, v = l.split("|", 1)
                        s = s.split()[0].strip()
                        if s and v.strip() and (s, v) not in seen_src:
                            seen_src.add((s, v))
                            cve_collector.append((rep.target_label, f"Host OS ({host_eco})", host_eco, s, v.strip()))
        elif os_id == "alpine":
            maj_min = ".".join(os_ver.split(".")[:2])
            host_eco = f"Alpine:v{maj_min}"
            _, apk_list = runner.run("apk info -v 2>/dev/null || true")
            for l in apk_list.splitlines():
                pm = re.match(r"^(.+)-([0-9][^-]*-r[0-9]+)$", l.strip())
                if pm:
                    cve_collector.append((rep.target_label, f"Host OS ({host_eco})", host_eco, pm.group(1), pm.group(2)))

        py_meta_b64 = base64.b64encode(
            b'import importlib.metadata as m,json;print(json.dumps([{"name":d.metadata["Name"],"version":d.version}for d in m.distributions()if d.metadata.get("Name")]))'
        ).decode()
        _, venv_raw = runner.run(
            'find "$HOME" -maxdepth 3 -path "$HOME/.cache" -prune -o -path "*/secscan/.venv" -prune -o '
            '-type f -path "*/bin/python3" -print 2>/dev/null | head -n 8 | '
            'while IFS= read -r pybin; do '
            '  vname=$( basename "$(dirname "$(dirname "$pybin")")" ); '
            '  parent=$( basename "$(dirname "$(dirname "$(dirname "$pybin")")")" ); '
            '  echo "===VENV:${parent}/${vname}==="; '
            f'  "$pybin" -c "$(echo {py_meta_b64} | base64 -d)" 2>/dev/null || echo "[]"; '
            'done'
        )
        cur_venv = None
        for vl in venv_raw.splitlines():
            if vl.startswith("===VENV:") and vl.endswith("==="):
                cur_venv = vl[8:-3]
            elif cur_venv and vl.strip().startswith("["):
                try:
                    for d in json.loads(vl.strip()):
                        if d.get("name") and d.get("version"):
                            cve_collector.append((rep.target_label, f"Python venv ({cur_venv})", "PyPI", str(d["name"]), str(d["version"])))
                except Exception:
                    pass
                cur_venv = None

        rep.findings.sort(key=lambda f: SEVERITY_RANK.get(f.severity, 9))
        return rep
    finally:
        runner.close()


# ---------------------------------------------------------------------------
# Batched OSV.dev CVE Query & Severity Enrichment
# ---------------------------------------------------------------------------
def _cvss_to_sev(score_str: str) -> str:
    m = re.search(r"(\d+\.\d+)", score_str)
    if m:
        val = float(m.group(1))
        if val >= 9.0:
            return "CRITICAL"
        if val >= 7.0:
            return "HIGH"
        if val >= 4.0:
            return "MEDIUM"
        return "LOW"
    return ""


def run_osv_cve_scan(
    reports: Dict[str, HostReport],
    cve_collector: List[Tuple[str, str, str, str, str]],
) -> None:
    if not cve_collector:
        return

    unique_queries: List[Tuple[str, str, str]] = sorted({(eco, name, ver) for _, _, eco, name, ver in cve_collector})
    print(f"\n[*] Querying OSV.dev CVE database for {len(unique_queries)} unique (ecosystem, package, version) tuples...")

    by_eco: Dict[str, List[Tuple[str, str, str]]] = {}
    for q in unique_queries:
        by_eco.setdefault(q[0], []).append(q)

    query_hits: Dict[Tuple[str, str, str], List[str]] = {}
    all_vuln_ids = set()

    for eco, items in by_eco.items():
        for i in range(0, len(items), 400):
            chunk = items[i:i + 400]
            payload = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
            req = urllib.request.Request(
                "https://api.osv.dev/v1/querybatch",
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"},
            )
            try:
                resp = json.loads(urllib.request.urlopen(req, timeout=25).read())
                for q_tuple, r in zip(chunk, resp.get("results", [])):
                    vids = [x["id"] for x in r.get("vulns", []) if x.get("id")]
                    if vids:
                        query_hits[q_tuple] = vids
                        all_vuln_ids.update(vids)
            except Exception as exc:
                print(f"    [!] OSV batch warning for {eco}: {exc}")

    prioritized_ids = sorted(
        all_vuln_ids,
        key=lambda vid: (
            0 if vid.startswith(("DSA-", "USN-", "GHSA-", "PYSEC-", "ALPINE-")) else
            1 if ("2026" in vid or "2025" in vid) else 2,
            vid,
        ),
    )
    ids_to_enrich = prioritized_ids[:450]
    if ids_to_enrich:
        print(f"[*] Enriching severity & fix metadata for {len(ids_to_enrich)} advisories from OSV.dev...")

    def _fetch_one(vid: str) -> Tuple[str, Dict[str, Any]]:
        try:
            d = json.loads(urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{vid}", timeout=12).read())
            cves = [a for a in d.get("aliases", []) if a.startswith("CVE-")]
            if not cves and "CVE-" in vid:
                m = re.search(r"(CVE-\d{4}-\d+)", vid)
                if m:
                    cves = [m.group(1)]

            db_sev = str((d.get("database_specific") or {}).get("severity") or "").upper()
            if db_sev == "MODERATE":
                db_sev = "MEDIUM"

            urg = ""
            fixed_by_eco: Dict[str, str] = {}
            any_fixed = ""
            for aff in d.get("affected") or []:
                aff_eco = str((aff.get("package") or {}).get("ecosystem") or "")
                eco_sp = aff.get("ecosystem_specific") or {}
                if eco_sp.get("urgency") and not urg:
                    urg = str(eco_sp["urgency"]).lower()
                for rng in aff.get("ranges") or []:
                    for ev in rng.get("events") or []:
                        if ev.get("fixed"):
                            f_v = str(ev["fixed"])
                            if aff_eco and aff_eco not in fixed_by_eco:
                                fixed_by_eco[aff_eco] = f_v
                            if not any_fixed:
                                any_fixed = f_v

            if not db_sev or db_sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                for s_entry in d.get("severity") or []:
                    cand = _cvss_to_sev(str(s_entry.get("score") or ""))
                    if cand:
                        db_sev = cand
                        break

            if urg in ("unimportant", "end-of-life"):
                db_sev = "LOW"
            elif not db_sev:
                db_sev = "HIGH" if vid.startswith(("DSA-", "USN-")) else "MEDIUM"

            summary = (d.get("summary") or d.get("details") or "")[:120].replace("\n", " ").strip()
            return vid, {"cves": cves, "sev": db_sev, "summary": summary, "fixed": any_fixed, "fixed_by_eco": fixed_by_eco, "urgency": urg}
        except Exception:
            fallback_sev = "HIGH" if vid.startswith(("DSA-", "USN-")) else "MEDIUM"
            return vid, {"cves": [], "sev": fallback_sev, "summary": "", "fixed": "", "fixed_by_eco": {}, "urgency": ""}

    vuln_meta: Dict[str, Dict[str, Any]] = {}
    if ids_to_enrich:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for vid, meta in pool.map(_fetch_one, ids_to_enrich):
                vuln_meta[vid] = meta

    grouped: Dict[Tuple[str, str, str], set] = {}
    for host_lbl, comp, eco, name, ver in cve_collector:
        grouped.setdefault((host_lbl, comp, eco), set()).add((name, ver))

    for (host_lbl, comp, eco), pkg_set in sorted(grouped.items()):
        rep = reports.get(host_lbl)
        if not rep:
            continue
        pkg_list = sorted(pkg_set)
        grp = CveSummaryGroup(component=comp, ecosystem=eco, scanned_count=len(pkg_list))
        ranked_rows: List[Tuple[int, str, str, str, str, str]] = []

        for name, ver in pkg_list:
            if eco.startswith("Debian:") and name == "linux":
                continue
            vids = query_hits.get((eco, name, ver), [])
            if not vids:
                continue

            seen_cve_keys = set()
            pkg_best_rank = 99
            pkg_cves: List[str] = []
            pkg_summary = ""
            pkg_fix = ""

            for vid in vids:
                meta = vuln_meta.get(vid, {"cves": [], "sev": "LOW", "summary": "", "fixed": "", "fixed_by_eco": {}, "urgency": ""})
                if meta.get("urgency") == "unimportant":
                    continue
                canonical = meta["cves"][0] if meta.get("cves") else vid
                if canonical in seen_cve_keys:
                    continue
                seen_cve_keys.add(canonical)

                sev = meta.get("sev", "MEDIUM")
                grp.advisory_count += 1
                if sev == "CRITICAL":
                    grp.critical_count += 1
                elif sev == "HIGH":
                    grp.high_count += 1
                elif sev == "MEDIUM":
                    grp.medium_count += 1
                else:
                    grp.low_count += 1

                rnk = SEVERITY_RANK.get(sev, 3)
                if rnk < pkg_best_rank:
                    pkg_best_rank = rnk
                    pkg_summary = meta.get("summary") or canonical
                eco_fix = (meta.get("fixed_by_eco") or {}).get(eco) or meta.get("fixed")
                if eco_fix and not pkg_fix:
                    pkg_fix = f"Upgrade >= {eco_fix}"
                pkg_cves.append(canonical)

            if seen_cve_keys:
                grp.vuln_pkg_count += 1
                best_sev = {0: "CRITICAL", 1: "HIGH", 2: "MEDIUM", 3: "LOW"}.get(pkg_best_rank, "LOW")
                if not pkg_fix:
                    if eco == "PyPI":
                        pkg_fix = f"pip install -U {name}"
                    elif eco.startswith("Alpine"):
                        pkg_fix = "Pull updated container image / apk upgrade"
                    elif eco.startswith(("Debian", "Ubuntu")):
                        pkg_fix = "sudo apt update && sudo apt full-upgrade"
                    else:
                        pkg_fix = "Update package / image"
                cve_display = ", ".join(pkg_cves[:3]) + (f" (+{len(pkg_cves)-3})" if len(pkg_cves) > 3 else "")
                ranked_rows.append((pkg_best_rank, f"{name}@{ver}", best_sev, cve_display, pkg_summary or "Known advisory", pkg_fix))

        ranked_rows.sort(key=lambda r: (r[0], r[1]))
        grp.top_items = [(r[1], r[2], r[3], r[4], r[5]) for r in ranked_rows[:12]]
        rep.cve_groups.append(grp)


# ---------------------------------------------------------------------------
# PDF Report Generator (ReportLab -> ~/Desktop/)
# ---------------------------------------------------------------------------
SEV_COLORS = {
    "CRITICAL": colors.HexColor("#991B1B"),
    "HIGH": colors.HexColor("#C2410C"),
    "MEDIUM": colors.HexColor("#B45309"),
    "LOW": colors.HexColor("#1D4ED8"),
    "INFO": colors.HexColor("#475569"),
}
SEV_BG = {
    "CRITICAL": colors.HexColor("#FEE2E2"),
    "HIGH": colors.HexColor("#FFEDD5"),
    "MEDIUM": colors.HexColor("#FEF3C7"),
    "LOW": colors.HexColor("#DBEAFE"),
    "INFO": colors.HexColor("#F1F5F9"),
}


def get_desktop_output_path(custom_output: Optional[str] = None) -> Path:
    if custom_output:
        out = Path(custom_output).expanduser().resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        return out

    desktop = Path.home() / "Desktop"
    try:
        desktop.mkdir(parents=True, exist_ok=True)
    except OSError:
        desktop = Path.cwd()

    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    return desktop / f"Security_CVE_Audit_Report_{stamp}.pdf"


def generate_pdf_report(reports: List[HostReport], output_path: Path) -> None:
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title="Infrastructure Security, Configuration & CVE Audit Report",
    )
    usable_w = A4[0] - 28 * mm
    styles = getSampleStyleSheet()

    st_title = ParagraphStyle(
        "DocTitle", parent=styles["Heading1"], fontName="Helvetica-Bold",
        fontSize=17, leading=21, textColor=colors.white, spaceAfter=2,
    )
    st_sub = ParagraphStyle(
        "DocSub", parent=styles["Normal"], fontName="Helvetica",
        fontSize=9.5, leading=13, textColor=colors.HexColor("#E2E8F0"),
    )
    st_h2 = ParagraphStyle(
        "SecH2", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=12.5, leading=16, textColor=colors.HexColor("#0F172A"),
        spaceBefore=10, spaceAfter=5, keepWithNext=True,
    )
    st_h3 = ParagraphStyle(
        "SecH3", parent=styles["Heading3"], fontName="Helvetica-Bold",
        fontSize=10.5, leading=14, textColor=colors.HexColor("#1E293B"),
        spaceBefore=8, spaceAfter=4, keepWithNext=True,
    )
    st_body = ParagraphStyle(
        "BodySm", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8.3, leading=11.2, textColor=colors.HexColor("#1E293B"),
    )
    st_cell = ParagraphStyle(
        "CellSm", parent=styles["Normal"], fontName="Helvetica",
        fontSize=7.6, leading=10.2, textColor=colors.HexColor("#1E293B"), wordWrap="CJK",
    )
    st_cell_b = ParagraphStyle("CellBold", parent=st_cell, fontName="Helvetica-Bold")
    st_hdr = ParagraphStyle("TblHdr", parent=st_cell, fontName="Helvetica-Bold", textColor=colors.white)
    st_code = ParagraphStyle(
        "CodeSm", parent=st_cell, fontName="Courier", fontSize=7.2, leading=9.5,
        textColor=colors.HexColor("#0F172A"), wordWrap="CJK",
    )

    def P(txt: Any, style: ParagraphStyle = st_cell) -> Paragraph:
        return Paragraph(xml_escape(str(txt or "-")), style)

    story: List[Any] = []

    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    banner = Table(
        [
            [Paragraph("Security, Configuration &amp; CVE Vulnerability Report", st_title)],
            [Paragraph(
                f"Generated: {xml_escape(now_str)} &nbsp;|&nbsp; Scanned Nodes: {len(reports)} &nbsp;|&nbsp; "
                f"CVE Source: OSV.dev + Host/Container/K8s Audits",
                st_sub,
            )],
        ],
        colWidths=[usable_w],
    )
    banner.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (0, 0), 11),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 11),
    ]))
    story.append(banner)
    story.append(Spacer(1, 8))

    story.append(Paragraph("1. Executive Multi-Node Scorecard", st_h2))
    score_rows = [[
        P("Target / Hostname", st_hdr),
        P("OS & Kernel", st_hdr),
        P("Workloads (Containers / K8s)", st_hdr),
        P("Config Findings (C/H/M/L)", st_hdr),
        P("Crit/High CVEs", st_hdr),
        P("Overall Risk", st_hdr),
    ]]
    for r in reports:
        c_cve, h_cve = r.total_crit_high_cves()
        cfg_counts = (
            f"{r.count_by_sev('CRITICAL')}C / {r.count_by_sev('HIGH')}H / "
            f"{r.count_by_sev('MEDIUM')}M / {r.count_by_sev('LOW')}L"
        )
        score_rows.append([
            P(f"{r.target_label}\n({r.hostname or 'unreachable'})", st_cell_b),
            P(f"{r.os_name or r.error}\n{r.kernel} ({r.arch})"),
            P(f"Containers: {r.docker_summary}\nK8s: {r.k8s_summary}"),
            P(cfg_counts),
            P(f"{c_cve} Critical\n{h_cve} High"),
            P(r.risk_rating(), st_cell_b),
        ])

    score_tbl = Table(
        score_rows,
        colWidths=[usable_w * 0.18, usable_w * 0.21, usable_w * 0.22, usable_w * 0.15, usable_w * 0.12, usable_w * 0.12],
        repeatRows=1,
    )
    score_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(score_tbl)
    story.append(Spacer(1, 8))

    for idx, r in enumerate(reports, start=1):
        if idx > 1:
            story.append(PageBreak())
        else:
            story.append(HRFlowable(width="100%", thickness=0.7, color=colors.HexColor("#CBD5E1"), spaceBefore=4, spaceAfter=6))

        story.append(Paragraph(f"Node {idx}: {xml_escape(r.target_label)} ({xml_escape(r.hostname or 'N/A')})", st_h2))

        meta_rows = [
            [P("Operating System", st_cell_b), P(f"{r.os_name} | Kernel {r.kernel} ({r.arch})"),
             P("Uptime", st_cell_b), P(r.uptime)],
            [P("Memory / Swap", st_cell_b), P(r.ram_summary),
             P("Disk Usage", st_cell_b), P(r.disk_summary)],
            [P("Containers", st_cell_b), P(r.docker_summary),
             P("Kubernetes", st_cell_b), P(r.k8s_summary)],
        ]
        meta_tbl = Table(meta_rows, colWidths=[usable_w * 0.15, usable_w * 0.35, usable_w * 0.14, usable_w * 0.36])
        meta_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
            ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 4.5),
        ]))
        story.append(meta_tbl)

        story.append(Paragraph("Security &amp; Configuration Findings + Recommended Solutions", st_h3))
        if not r.findings:
            story.append(Paragraph("No host, SSH, container, or Kubernetes misconfigurations detected.", st_body))
        else:
            f_rows = [[
                P("Severity", st_hdr),
                P("Area", st_hdr),
                P("Finding & Evidence", st_hdr),
                P("Recommended Solution / Fix", st_hdr),
            ]]
            row_styles = [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4.5),
            ]
            for r_i, f in enumerate(r.findings, start=1):
                sev_style = ParagraphStyle(f"Sev_{r_i}", parent=st_cell_b, textColor=SEV_COLORS.get(f.severity, colors.black))
                f_rows.append([
                    Paragraph(xml_escape(f.severity), sev_style),
                    P(f.category, st_cell_b),
                    Paragraph(f"<b>{xml_escape(f.title)}</b><br/>{xml_escape(f.detail)}", st_cell),
                    P(f.remediation, st_code),
                ])
                row_styles.append(("BACKGROUND", (0, r_i), (0, r_i), SEV_BG.get(f.severity, colors.white)))

            f_tbl = Table(f_rows, colWidths=[usable_w * 0.11, usable_w * 0.11, usable_w * 0.41, usable_w * 0.37], repeatRows=1)
            f_tbl.setStyle(TableStyle(row_styles))
            story.append(f_tbl)

        story.append(Paragraph("Package &amp; Container CVE Scan Summary (OSV.dev)", st_h3))
        if not r.cve_groups:
            story.append(Paragraph("No scannable package manifests discovered on this node.", st_body))
        else:
            cg_rows = [[
                P("Component / Environment", st_hdr),
                P("Ecosystem", st_hdr),
                P("Scanned Pkgs", st_hdr),
                P("Vuln Pkgs", st_hdr),
                P("Critical", st_hdr),
                P("High", st_hdr),
                P("Med / Low", st_hdr),
            ]]
            top_cves_flat: List[Tuple[int, str, str, str, str, str, str]] = []
            for cg in r.cve_groups:
                cg_rows.append([
                    P(cg.component, st_cell_b),
                    P(cg.ecosystem),
                    P(cg.scanned_count),
                    P(cg.vuln_pkg_count),
                    P(cg.critical_count, st_cell_b if cg.critical_count else st_cell),
                    P(cg.high_count, st_cell_b if cg.high_count else st_cell),
                    P(f"{cg.medium_count} / {cg.low_count}"),
                ])
                for pkg_v, sev, cve_s, summ, fix_h in cg.top_items:
                    top_cves_flat.append((SEVERITY_RANK.get(sev, 3), cg.component, pkg_v, sev, cve_s, summ, fix_h))

            cg_tbl = Table(
                cg_rows,
                colWidths=[usable_w * 0.32, usable_w * 0.14, usable_w * 0.11, usable_w * 0.11, usable_w * 0.10, usable_w * 0.10, usable_w * 0.12],
                repeatRows=1,
            )
            cg_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(cg_tbl)

            top_cves_flat.sort(key=lambda x: (x[0], x[1], x[2]))
            if top_cves_flat:
                story.append(Spacer(1, 5))
                story.append(Paragraph("Top Prioritized CVEs &amp; Upgrade Remedies (Up to 20 Highest Severity)", st_body))
                story.append(Spacer(1, 3))
                tc_rows = [[
                    P("Severity", st_hdr),
                    P("Component", st_hdr),
                    P("Package@Version", st_hdr),
                    P("CVE / Advisory IDs", st_hdr),
                    P("Remediation", st_hdr),
                ]]
                for _, comp_n, pkg_v, sev, cve_s, summ, fix_h in top_cves_flat[:20]:
                    s_st = ParagraphStyle("CveSev", parent=st_cell_b, textColor=SEV_COLORS.get(sev, colors.black))
                    tc_rows.append([
                        Paragraph(xml_escape(sev), s_st),
                        P(comp_n),
                        P(pkg_v, st_code),
                        P(f"{cve_s}\n{summ[:75]}"),
                        P(fix_h, st_code),
                    ])
                tc_tbl = Table(
                    tc_rows,
                    colWidths=[usable_w * 0.11, usable_w * 0.21, usable_w * 0.19, usable_w * 0.29, usable_w * 0.20],
                    repeatRows=1,
                )
                tc_tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]))
                story.append(tc_tbl)

        if r.containers:
            story.append(Paragraph("Container Inventory &amp; Security Profile", st_h3))
            c_rows = [[
                P("Container", st_hdr),
                P("Image", st_hdr),
                P("Base OS", st_hdr),
                P("Status / Restarts", st_hdr),
                P("Net / User / Priv", st_hdr),
                P("Image Age", st_hdr),
            ]]
            for cs in r.containers[:35]:
                c_rows.append([
                    P(cs.name, st_cell_b),
                    P(cs.image),
                    P(cs.base_os or "-"),
                    P(f"{cs.status} ({cs.restarts})"),
                    P(f"{cs.net_mode} | {cs.user}" + (" | PRIV!" if cs.privileged else "")),
                    P(f"{cs.age_days}d"),
                ])
            c_tbl = Table(
                c_rows,
                colWidths=[usable_w * 0.17, usable_w * 0.27, usable_w * 0.13, usable_w * 0.14, usable_w * 0.19, usable_w * 0.10],
                repeatRows=1,
            )
            c_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3.8),
            ]))
            story.append(c_tbl)

        wildcard_ports = [p for p in r.ports if p.wildcard]
        if wildcard_ports:
            story.append(Paragraph("Exposed Wildcard Listening Ports (0.0.0.0 / * / [::])", st_h3))
            p_rows = [[P("Port / Proto", st_hdr), P("Bind Address", st_hdr), P("Process / Service", st_hdr)]]
            for pe in wildcard_ports[:30]:
                p_rows.append([P(f"{pe.port}/{pe.proto}", st_cell_b), P(pe.bind), P(pe.process)])
            p_tbl = Table(p_rows, colWidths=[usable_w * 0.20, usable_w * 0.25, usable_w * 0.55], repeatRows=1)
            p_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 3.8),
            ]))
            story.append(p_tbl)

    doc.build(story)


# ---------------------------------------------------------------------------
# Interactive CLI Entrypoint
# ---------------------------------------------------------------------------
def interactive_menu() -> Tuple[bool, List[str]]:
    print("\n" + "=" * 70)
    print("  HOMELAB & SERVER SECURITY, CONFIG & CVE VULNERABILITY SCANNER")
    print("=" * 70)
    print("  Select what you would like to scan:")
    print("    [1] This system only (local)")
    print("    [2] Remote SSH server(s) (e.g. user@192.168.1.50)")
    print("    [3] BOTH this system + remote SSH server(s) in one combined PDF")
    print("-" * 70)

    while True:
        choice = input("  Enter choice [1/2/3] (default: 1): ").strip() or "1"
        if choice in ("1", "2", "3"):
            break
        print("  Please enter 1, 2, or 3.")

    scan_local = choice in ("1", "3")
    ssh_targets: List[str] = []

    if choice in ("2", "3"):
        while not ssh_targets:
            raw = input("  Enter SSH server(s) [user@host[:port], comma-separated]: ").strip()
            ssh_targets = [t.strip() for t in re.split(r"[,\s]+", raw) if t.strip()]
            if not ssh_targets:
                print("  Please enter at least one user@server target.")

    targets_desc = ([] if not scan_local else [f"Local ({socket.gethostname()})"]) + ssh_targets
    print(f"\n  Ready to scan: {', '.join(targets_desc)}")
    input("  Press ENTER to run the scan (passwords will be requested only as needed)... ")
    return scan_local, ssh_targets


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Interactive Local & SSH Security, Docker, Kubernetes & OSV.dev CVE Scanner -> PDF on Desktop"
    )
    parser.add_argument("--local", action="store_true", help="Scan local machine without interactive menu")
    parser.add_argument("--ssh", nargs="*", default=None, metavar="USER@HOST", help="Remote SSH server(s) to scan")
    parser.add_argument("--no-sudo", action="store_true", help="Do not prompt for sudo passwords")
    parser.add_argument("-o", "--output", default=None, help="Custom output PDF path (defaults to ~/Desktop/)")
    args = parser.parse_args()

    if args.local or args.ssh is not None:
        scan_local = args.local or (args.ssh is not None and len(args.ssh) == 0)
        ssh_targets = args.ssh or []
    else:
        try:
            scan_local, ssh_targets = interactive_menu()
        except (KeyboardInterrupt, EOFError):
            print("\nAborted.")
            return 130

    runners: List[TargetRunner] = []
    if scan_local:
        runners.append(TargetRunner("localhost", is_local=True, ask_sudo=not args.no_sudo))
    for t in ssh_targets:
        runners.append(TargetRunner(t, is_local=False, ask_sudo=not args.no_sudo))

    cve_collector: List[Tuple[str, str, str, str, str]] = []
    reports_list: List[HostReport] = []
    reports_by_label: Dict[str, HostReport] = {}

    for rnr in runners:
        rep = scan_host(rnr, cve_collector)
        reports_list.append(rep)
        reports_by_label[rep.target_label] = rep

    run_osv_cve_scan(reports_by_label, cve_collector)

    out_pdf = get_desktop_output_path(args.output)
    print(f"\n[*] Generating PDF report -> {out_pdf} ...")
    generate_pdf_report(reports_list, out_pdf)

    print("\n" + "=" * 70)
    print("  SCAN COMPLETE")
    print("=" * 70)
    for r in reports_list:
        c_cve, h_cve = r.total_crit_high_cves()
        print(
            f"  - {r.target_label:<28} | Risk: {r.risk_rating():<15} | "
            f"Findings: {len(r.findings):2d} | Crit/High CVEs: {c_cve}/{h_cve}"
        )
    print("-" * 70)
    print(f"  PDF Report saved to Desktop:\n  {out_pdf}")
    print("=" * 70 + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
