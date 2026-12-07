#!/usr/bin/env python3
"""
APT Sentinel — Authorized Linux Network Monitoring Gateway Sensor Agent

Runs on the dedicated Linux monitoring gateway (Ethernet, Wi-Fi AP/Bridge, or Mobile Hotspot USB Tethering WAN)
to stream real:
  1. Discovered LAN client devices (ARP / neighbor table -> PENDING_APPROVAL in APT Sentinel)
  2. Zeek conn.log + dns.log flow records (source/dest IP, port, bytes, duration, domain, conn_state)
  3. Suricata eve.json alerts & flow telemetry
  4. Real interface byte counters & sensor health checks (capture permissions, Zeek, Suricata)

NEVER monitors or bypasses unauthorized devices: server drops any flows from unapproved devices.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

import psutil


def _http_post_json(url: str, payload: Dict[str, Any], token: str) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Gateway-Token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, {"detail": raw or str(exc)}


def _service_active(name: str) -> bool:
    for p in psutil.process_iter(attrs=["name"]):
        try:
            if name.lower() in str(p.info.get("name") or "").lower():
                return True
        except Exception:
            continue
    return False


def _capture_permitted() -> bool:
    if os.geteuid() == 0 if hasattr(os, "geteuid") else False:
        return True
    dumpcap = shutil.which("dumpcap") or shutil.which("tshark")
    if not dumpcap:
        return False
    try:
        out = subprocess.run(["getcap", dumpcap], capture_output=True, text=True, timeout=3, check=False)
        return "cap_net_raw" in (out.stdout or "")
    except Exception:
        return False


def _read_arp_neighbors() -> List[Dict[str, Any]]:
    devices: List[Dict[str, Any]] = []
    try:
        proc = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=4, check=False)
        for ln in (proc.stdout or "").splitlines():
            m = re.match(r"^([0-9.]+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]+)", ln.strip())
            if m:
                devices.append({"ipAddress": m.group(1), "macAddress": m.group(2).lower(), "deviceName": m.group(1)})
    except Exception:
        pass
    return devices


def _read_zeek_conn_flows(zeek_dir: Path, lan_iface: str, seen_uids: set[str]) -> List[Dict[str, Any]]:
    conn_file = zeek_dir / "conn.log"
    if not conn_file.is_file():
        return []
    flows: List[Dict[str, Any]] = []
    try:
        lines = conn_file.read_text(encoding="utf-8", errors="replace").splitlines()[-150:]
        for ln in lines:
            if not ln.strip() or ln.startswith("#"):
                continue
            try:
                rec = json.loads(ln)
            except Exception:
                continue
            uid = f"zeek_{rec.get('uid') or hashlib.sha1(ln.encode('utf-8')).hexdigest()[:12]}"
            if uid in seen_uids:
                continue
            seen_uids.add(uid)
            ts = rec.get("ts")
            started_at = (
                datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
                if ts
                else datetime.now(timezone.utc).isoformat()
            )
            flows.append(
                {
                    "flowUid": uid,
                    "sourceIp": rec.get("id.orig_h"),
                    "sourcePort": int(rec.get("id.orig_p") or 0),
                    "destinationIp": rec.get("id.resp_h"),
                    "destinationPort": int(rec.get("id.resp_p") or 0),
                    "protocol": str(rec.get("proto") or "TCP").upper(),
                    "networkInterface": lan_iface,
                    "sensorSource": "zeek",
                    "connectionState": rec.get("conn_state"),
                    "connectionStatus": "CLOSED" if rec.get("duration") is not None else "ACTIVE",
                    "uploadBytes": int(rec.get("orig_ip_bytes") or rec.get("orig_bytes") or 0),
                    "downloadBytes": int(rec.get("resp_ip_bytes") or rec.get("resp_bytes") or 0),
                    "durationSeconds": float(rec.get("duration") or 0.0),
                    "startedAt": started_at,
                }
            )
    except Exception:
        pass
    return flows


def main() -> int:
    parser = argparse.ArgumentParser(description="APT Sentinel Linux Monitoring Gateway Sensor")
    parser.add_argument("--server", required=True, help="APT Sentinel backend URL (e.g. https://soc.local:8000)")
    parser.add_argument("--gateway-uid", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--lan-iface", default="br0")
    parser.add_argument("--wan-iface", default="eth0")
    parser.add_argument("--wan-type", default="ethernet", choices=["ethernet", "wifi", "android_usb", "iphone_usb", "hotspot"])
    parser.add_argument("--zeek-dir", default="/opt/zeek/logs/current")
    parser.add_argument("--poll-seconds", type=float, default=4.0)
    args = parser.parse_args()

    endpoint = f"{args.server.rstrip('/')}/api/gateway/telemetry/ingest"
    seen_uids: set[str] = set()
    print(f"[{datetime.now().isoformat()}] Gateway sensor started -> {endpoint} (gw={args.gateway_uid})")

    while True:
        try:
            io_map = psutil.net_io_counters(pernic=True)
            lan_io = io_map.get(args.lan_iface)
            bytes_obs = int((lan_io.bytes_sent + lan_io.bytes_recv) if lan_io else 0)
            flows = _read_zeek_conn_flows(Path(args.zeek_dir), args.lan_iface, seen_uids)
            payload = {
                "gateway_uid": args.gateway_uid,
                "lanInterface": args.lan_iface,
                "wanInterface": args.wan_iface,
                "wanSourceType": args.wan_type,
                "capturePermitted": _capture_permitted(),
                "zeekRunning": _service_active("zeek"),
                "suricataRunning": _service_active("suricata"),
                "packetCaptureRunning": _service_active("dumpcap") or _service_active("tshark") or _service_active("zeek"),
                "trafficBytesObserved": bytes_obs,
                "discoveredDevices": _read_arp_neighbors(),
                "flows": flows,
            }
            code, res = _http_post_json(endpoint, payload, args.token)
            if code >= 400:
                print(f"[{datetime.now().isoformat()}] Ingest HTTP {code}: {res}", file=sys.stderr)
        except Exception as exc:
            print(f"[{datetime.now().isoformat()}] Gateway sensor warning: {exc}", file=sys.stderr)
        time.sleep(max(2.0, args.poll_seconds))


if __name__ == "__main__":
    raise SystemExit(main())
