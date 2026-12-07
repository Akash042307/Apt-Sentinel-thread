#!/usr/bin/env python3
"""
APT Sentinel — Authorized Linux Endpoint Agent (Ubuntu / Debian / RHEL / Fedora)

Provides Linux-native enrollment consent, systemd user service installation/removal,
offline SQLite event buffering + reconnect sync, least-privilege permission enforcement,
/var/log/auth.log & journalctl SSH/sudo event collection, /sys/block USB detection,
and SHA-256 File Integrity Monitoring on explicitly configured system paths.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

AGENT_DIR = Path(__file__).resolve().parent
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

import windows_endpoint_agent as core_agent  # noqa: E402


def _install_systemd_user_unit(args_tail: list[str]) -> int:
    unit_path = core_agent.LINUX_SERVICE_PATH
    unit_path.parent.mkdir(parents=True, exist_ok=True)
    script_abs = str(Path(__file__).resolve())
    exec_args = " ".join(args_tail)
    unit_text = (
        "[Unit]\n"
        "Description=APT Sentinel Authorized Linux Endpoint Agent\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        f"ExecStart={sys.executable} {script_abs} {exec_args}\n"
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )
    unit_path.write_text(unit_text, encoding="utf-8")
    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
    subprocess.run(["systemctl", "--user", "enable", "--now", "apt-sentinel-agent.service"], check=False)
    print(f"Installed & started systemd user service: {unit_path}")
    return 0


def main() -> int:
    if "--install-systemd" in sys.argv:
        tail = [a for a in sys.argv[1:] if a != "--install-systemd"]
        return _install_systemd_user_unit(tail)
    return core_agent.main()


if __name__ == "__main__":
    raise SystemExit(main())
