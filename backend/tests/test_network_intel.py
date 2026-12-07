"""Comprehensive tests for APT Sentinel Real Wireshark TShark, Nmap, IP Intelligence & Network Analytics."""

import os
from pathlib import Path
import secrets
import socket
import sys

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_apt_sentinel.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{TEST_DB_PATH.as_posix()}")
os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_suite_32bytes_min")
os.environ.setdefault("APP_ENV", "test")

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services.ip_intelligence_service import (  # noqa: E402
    classify_communication_scope,
    classify_ip_address,
    lookup_mac_vendor,
)
from app.services.nmap_discovery_service import (  # noqa: E402
    parse_nmap_xml_hosts,
    validate_authorized_cidr,
)
from app.services.wireshark_service import (  # noqa: E402
    NetworkAptDetectionEngine,
    build_protocol_tree_from_packet,
    parse_tshark_field_line,
    validate_display_filter,
)


def _register_headers_with_role(client: TestClient, role_name: str = "Security Administrator") -> tuple[dict[str, str], str]:
    from app.models.entities import Role, User

    suffix = secrets.token_hex(4)
    email = f"net_{suffix}@example.com"
    password = f"StrongNetPass!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={
            "username": f"net_{suffix}",
            "email": email,
            "full_name": "Network Security Operator",
            "password": password,
        },
    )
    assert reg.status_code in (200, 201), reg.text

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == role_name).first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    token = login.json().get("accessToken") or login.json().get("access_token")
    assert token
    return {"Authorization": f"Bearer {token}"}, token


def test_ip_address_9_classifications_and_lan_wan_scopes() -> None:
    assert classify_ip_address("192.168.1.25")["classification"] == "Private IPv4"
    assert classify_ip_address("10.0.0.5")["isPrivate"] is True
    assert classify_ip_address("8.8.8.8")["classification"] == "Public IPv4"
    assert classify_ip_address("8.8.8.8")["isPublic"] is True
    assert classify_ip_address("127.0.0.1")["classification"] == "Loopback"
    assert classify_ip_address("127.0.0.1")["geoStatus"] == "Localhost"
    assert classify_ip_address("169.254.10.20")["classification"] == "Link-local"
    assert classify_ip_address("169.254.10.20")["geoStatus"] == "Link-Local"
    assert classify_ip_address("224.0.0.251")["classification"] == "Multicast"
    assert classify_ip_address("240.0.0.1")["classification"] == "Reserved"
    assert classify_ip_address("0.0.0.0")["classification"] == "Unspecified"
    assert classify_ip_address("2606:4700:4700::1111")["classification"] == "IPv6 Global"
    assert classify_ip_address("fd12:3456:789a::1")["classification"] == "IPv6 Unique-Local"

    lan = classify_communication_scope("192.168.1.10", "192.168.1.1")
    assert lan["scope"] == "LAN" and lan["flowType"] == "Private-to-Private"

    wan = classify_communication_scope("192.168.1.10", "8.8.8.8")
    assert wan["scope"] == "WAN" and wan["flowType"] == "Private-to-Public"

    loc = classify_communication_scope("127.0.0.1", "127.0.0.1")
    assert loc["scope"] == "LOCALHOST" and loc["flowType"] == "Localhost"

    assert lookup_mac_vendor("DC:4A:3E:11:22:33") == "HP Inc."


def test_tshark_field_parsing_protocol_tree_and_evidence_detector() -> None:
    local_ips = {"192.168.1.50", "127.0.0.1"}

    # DNS query over UDP
    dns_line = (
        "1\t1733200000.123\t2026-12-05T06:00:00Z\t84\teth:ethertype:ip:udp:dns\t"
        "dc:4a:3e:01:02:03\t50:c7:bf:aa:bb:cc\t192.168.1.50\t8.8.8.8\t\t\t"
        "\t\t54321\t53\t\texample.com\t0\tDNS\tStandard query 0x1a2b A example.com"
    )
    pkt_dns = parse_tshark_field_line(dns_line, local_ips=local_ips)
    assert pkt_dns is not None
    assert pkt_dns["protocol"] == "DNS"
    assert pkt_dns["trafficScope"] == "WAN"
    assert pkt_dns["direction"] == "outbound"
    assert pkt_dns["dnsQuery"] == "example.com"
    tree = build_protocol_tree_from_packet(pkt_dns)
    assert len(tree["layers"]) >= 5
    assert tree["payloadIncluded"] is False

    # IPv6 TLS over TCP
    tls_line = (
        "2\t1733200001.5\t2026-12-05T06:00:01Z\t156\teth:ethertype:ipv6:tcp:tls\t"
        "dc:4a:3e:01:02:03\t50:c7:bf:aa:bb:cc\t\t\t2401:4900::10\t2606:4700:4700::1111\t"
        "51234\t443\t\t\t0x018\t\t\tTLS\tClient Hello"
    )
    pkt_tls = parse_tshark_field_line(tls_line, local_ips=local_ips)
    assert pkt_tls is not None
    assert pkt_tls["ipVersion"] == 6
    assert pkt_tls["dstPort"] == 443

    # ARP packet (no IP layer)
    arp_line = "3\t1733200002.0\t2026-12-05T06:00:02Z\t42\teth:ethertype:arp\tdc:4a:3e:01:02:03\tff:ff:ff:ff:ff:ff\t\t\t\t\t\t\t\t\t\t\t\tARP\tWho has 192.168.1.1?"
    pkt_arp = parse_tshark_field_line(arp_line, local_ips=local_ips)
    assert pkt_arp is not None
    assert pkt_arp["protocol"] == "ARP"

    # Detector MUST NOT flag benign public 8.8.8.8 traffic solely because it is public
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        det = NetworkAptDetectionEngine()
        assert det.evaluate_packet(pkt_dns, db, "cap_test_unit") is None

        # High-risk port 4444 SHOULD emit evidence-based alert
        c2_pkt = {**pkt_tls, "srcIp": "192.168.1.50", "dstIp": "198.51.100.203", "dstPort": 4444, "protocol": "TCP"}
        alert = det.evaluate_packet(c2_pkt, db, "cap_test_unit")
        assert alert is not None
        assert alert["severity"] in ("HIGH", "CRITICAL")
        assert "198.51.100.203" in alert["evidence"]
    finally:
        db.close()


def test_filter_validation_and_nmap_guards() -> None:
    assert validate_display_filter("tcp.port == 443")["valid"] is True
    assert validate_display_filter("ip.addr == 192.168.1.1")["valid"] is True
    assert validate_display_filter("tcp; calc.exe")["valid"] is False
    assert validate_display_filter("ip == ")["valid"] is False

    # Nmap XML parser & CIDR validation
    xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><status state="up"/><address addr="192.168.1.1" addrtype="ipv4"/>
        <address addr="50:C7:BF:11:22:33" addrtype="mac" vendor="TP-Link"/>
        <hostnames><hostname name="router.lan"/></hostnames>
      </host>
    </nmaprun>"""
    hosts = parse_nmap_xml_hosts(xml)
    assert len(hosts) == 1
    assert hosts[0]["ipAddress"] == "192.168.1.1"
    assert hosts[0]["hostname"] == "router.lan"

    try:
        validate_authorized_cidr("192.168.1.0/24", authorized_confirmed=False)
        raise AssertionError("Expected consent ValueError")
    except ValueError as exc:
        assert "consent" in str(exc).lower() or "authorization" in str(exc).lower()

    try:
        validate_authorized_cidr("8.8.8.0/24", authorized_confirmed=True)
        raise AssertionError("Expected public CIDR rejection")
    except ValueError:
        pass


def test_network_intel_api_endpoints_websocket_and_live_host_checks() -> None:
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as client:
        headers, token = _register_headers_with_role(client, "Security Administrator")
        analyst_headers, _ = _register_headers_with_role(client, "Security Analyst")

        # Generate real localhost socket traffic from this host so OS sockets/ARP are active
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            try:
                s.connect(("127.0.0.1", 9))
            except OSError:
                pass

        # 1. Health, status, interfaces, devices, settings
        health = client.get("/api/network/health", headers=headers)
        assert health.status_code == 200
        assert "tshark" in health.json() and "npcap" in health.json() and "nmap" in health.json()

        ifaces = client.get("/api/network/interfaces", headers=headers)
        assert ifaces.status_code == 200
        assert len(ifaces.json()["interfaces"]) >= 1

        devs = client.get("/api/network/devices?refresh_arp=true", headers=headers)
        assert devs.status_code == 200
        assert "disclaimer" in devs.json()

        # 2. IP Intelligence isolation rules
        priv = client.get("/api/network/ip-intelligence/192.168.1.55", headers=headers)
        assert priv.status_code == 200
        assert priv.json()["intelligence"]["geoStatus"] == "Private Network – No Public Geolocation"

        loc = client.get("/api/network/ip-intelligence/127.0.0.1", headers=headers)
        assert loc.status_code == 200
        assert loc.json()["intelligence"]["geoStatus"] == "Localhost"

        bad_ip = client.get("/api/network/ip-intelligence/999.999.999.999", headers=headers)
        assert bad_ip.status_code == 422

        # 3. Capture consent & missing TShark/Npcap graceful error handling
        no_consent = client.post(
            "/api/network/capture/start",
            headers=headers,
            json={"interface_id": "lo", "consent_confirmed": False},
        )
        assert no_consent.status_code == 422

        cap_try = client.post(
            "/api/network/capture/start",
            headers=headers,
            json={"interface_id": "lo", "consent_confirmed": True},
        )
        # Either starts cleanly (200) if TShark+Npcap installed, or returns 424 missing dependency cleanly
        assert cap_try.status_code in (200, 424)
        stop_try = client.post("/api/network/capture/stop", headers=headers)
        assert stop_try.status_code == 200

        # 4. Invalid filter & PCAP upload validation
        bad_flt = client.post("/api/network/filter", headers=headers, json={"display_filter": "tcp; whoami"})
        assert bad_flt.status_code == 422

        bad_pcap = client.post(
            "/api/network/pcap/upload",
            headers=headers,
            files={"file": ("../../not_a_pcap.txt", b"hello world invalid bytes", "text/plain")},
        )
        assert bad_pcap.status_code == 422

        # 5. Authenticated WebSocket /ws/network/packets
        with client.websocket_connect(f"/ws/network/packets?token={token}") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "capture:status"
            ws.send_json({"type": "ping"})
            pong = ws.receive_json()
            assert pong["type"] == "pong"

        # 6. Statistics, alerts, RBAC & retention cleanup
        assert client.get("/api/network/statistics", headers=headers).status_code == 200
        assert client.get("/api/network/alerts", headers=headers).status_code == 200
        assert client.post("/api/network/settings/cleanup", headers=analyst_headers).status_code == 403
        assert client.post("/api/network/settings/cleanup", headers=headers).status_code == 200

        # 7. Nmap discovery authorization & missing binary handling
        nmap_no_auth = client.post(
            "/api/network/discovery/start",
            headers=headers,
            json={"target_cidr": "192.168.1.0/24", "authorized_confirmed": False},
        )
        assert nmap_no_auth.status_code == 422

        nmap_pub = client.post(
            "/api/network/discovery/start",
            headers=headers,
            json={"target_cidr": "8.8.8.0/24", "authorized_confirmed": True},
        )
        assert nmap_pub.status_code == 422
