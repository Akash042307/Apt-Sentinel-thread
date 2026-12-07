"""Phase 2 Tests: Cross-Platform Endpoint Agent Collectors, Offline Queue & Permission Enforcement."""

import json
import os
from pathlib import Path
import secrets
import sys
from unittest.mock import patch

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
AGENT_DIR = BACKEND_DIR / "agent"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

TEST_DB_PATH = BACKEND_DIR / "test_apt_sentinel.db"
os.environ.setdefault("DATABASE_URL", f"sqlite:///{TEST_DB_PATH.as_posix()}")
os.environ.setdefault("JWT_SECRET_KEY", "test_secret_key_for_pytest_suite_32bytes_min")
os.environ.setdefault("APP_ENV", "test")

from app.core.database import Base, SessionLocal, engine, ensure_schema_columns  # noqa: E402
from app.core.rate_limit import rate_limiter  # noqa: E402
from app.main import app  # noqa: E402
from app.models.entities import Role, User  # noqa: E402
from endpoint_collectors import (  # noqa: E402
    OfflineEventQueue,
    collect_fim_telemetry,
    collect_permitted_events,
    parse_linux_auth_lines,
)
from windows_endpoint_agent import _flush_or_queue_events, _print_agent_status, _uninstall_agent  # noqa: E402


def _setup_admin_and_enroll(client: TestClient) -> tuple[dict[str, str], str, str]:
    rate_limiter._hits.clear()
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns()
    suffix = secrets.token_hex(4)
    email = f"p2_admin_{suffix}@example.com"
    password = f"StrongPhase2!{suffix}"
    reg = client.post(
        "/api/auth/register",
        json={"username": f"p2_admin_{suffix}", "email": email, "full_name": "Phase2 Admin", "password": password},
    )
    assert reg.status_code in (200, 201), reg.text
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        role = db.query(Role).filter(Role.name == "Security Administrator").first()
        if user and role:
            user.role_id = role.id
            db.commit()
    finally:
        db.close()

    login = client.post("/api/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    tok = login.json().get("accessToken") or login.json().get("access_token")
    headers = {"Authorization": f"Bearer {tok}"}

    inv = client.post(
        "/api/endpoints/pre-register/invite",
        headers=headers,
        json={
            "hostname": f"phase2-host-{suffix}",
            "target_ip": "10.30.1.44",
            "os_platform": "Linux",
            "department": "SecOps",
            "ttl_minutes": 15,
            "monitoring_permissions": {
                "system_health": True,
                "process_metadata": True,
                "auth_events": False,
                "network_metadata": True,
                "file_integrity": False,
                "usb_events": True,
            },
        },
    )
    assert inv.status_code == 200, inv.text
    code = inv.json()["invite"]["inviteCode"]

    enroll = client.post(
        "/api/endpoints/enroll",
        json={
            "enrollment_code": code,
            "device_name": f"Phase2 Workstation {suffix}",
            "hostname": f"phase2-host-{suffix}",
            "os": "Linux",
            "os_version": "Ubuntu 24.04 LTS",
            "lan_ip": "10.30.1.44",
            "username": "opsuser",
            "user_consented": True,
        },
    )
    assert enroll.status_code == 201, enroll.text
    enr_uid = enroll.json()["enrollment"]["enrollmentUid"]
    claim_secret = enroll.json()["claim_secret"]

    approved = client.post(
        f"/api/endpoints/enrollment-requests/{enr_uid}/approve",
        headers=headers,
        json={"department": "SecOps"},
    )
    assert approved.status_code == 200, approved.text
    endpoint_id = approved.json()["endpointId"]

    claim = client.get(f"/api/endpoints/enroll/{enr_uid}/status", headers={"X-Claim-Secret": claim_secret})
    assert claim.status_code == 200, claim.text
    agent_token = claim.json()["agent_token"]
    return headers, endpoint_id, agent_token


def test_offline_event_queue_persistence_and_cap(tmp_path: Path) -> None:
    q_db = tmp_path / "agent_queue.db"
    queue = OfflineEventQueue(db_path=q_db, max_items=3)

    inserted = queue.enqueue(
        [
            {"event_type": "EV_1", "category": "process"},
            {"event_type": "EV_2", "category": "network"},
            {"event_type": "EV_3", "category": "usb"},
            {"event_type": "EV_4", "category": "authentication"},
        ]
    )
    assert inserted == 4
    # Oldest row should be pruned so queue remains bounded at max_items=3
    assert queue.count() == 3

    reopened = OfflineEventQueue(db_path=q_db, max_items=3)
    batch = reopened.peek_batch(limit=10)
    assert [ev["event_type"] for _, ev in batch] == ["EV_2", "EV_3", "EV_4"]

    reopened.remove_ids([batch[0][0], batch[1][0]])
    assert reopened.count() == 1
    assert [ev["event_type"] for _, ev in reopened.peek_batch(10)] == ["EV_4"]


def test_flush_or_queue_events_offline_then_reconnect(tmp_path: Path) -> None:
    q_db = tmp_path / "reconnect_queue.db"
    queue = OfflineEventQueue(db_path=q_db, max_items=50)

    ev_offline = [{"event_type": "USB_DEVICE_CONNECTED", "category": "usb", "severity": "medium"}]
    with patch("windows_endpoint_agent._http_json", side_effect=RuntimeError("offline")):
        _flush_or_queue_events("http://127.0.0.1:8000", "ep-1", "tok-1", ev_offline, queue, None)
    assert queue.count() == 1

    delivered_batches: list[list[dict]] = []

    def _fake_http(method: str, url: str, payload: dict | None = None, agent_token=None, timeout=12, ssl_ctx=None) -> tuple[int, dict]:
        assert method == "POST"
        assert url.endswith("/api/telemetry/events")
        assert payload is not None
        delivered_batches.append(payload["events"])
        return 200, {"success": True, "ingested": len(payload["events"])}

    ev_live = [{"event_type": "NETWORK_CONNECTION", "category": "network", "severity": "info"}]
    with patch("windows_endpoint_agent._http_json", side_effect=_fake_http):
        _flush_or_queue_events("http://127.0.0.1:8000", "ep-1", "tok-1", ev_live, queue, None)

    assert queue.count() == 0
    assert len(delivered_batches) == 1
    assert [e["event_type"] for e in delivered_batches[0]] == ["USB_DEVICE_CONNECTED", "NETWORK_CONNECTION"]


def test_linux_auth_parser_and_fim_collector(tmp_path: Path) -> None:
    seen: set[str] = set()
    lines = [
        "Dec  6 10:15:01 srv1 sshd[1201]: Failed password for invalid user admin from 203.0.113.5 port 54012 ssh2",
        "Dec  6 10:15:05 srv1 sshd[1202]: Accepted publickey for opsuser from 10.20.0.8 port 49122 ssh2",
        "Dec  6 10:16:10 srv1 sudo: opsuser : TTY=pts/0 ; PWD=/home/opsuser ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    ]
    parsed = parse_linux_auth_lines(lines, seen)
    assert [e["event_type"] for e in parsed] == ["AUTHENTICATION", "AUTHENTICATION", "PRIVILEGE_EVENT"]
    assert parsed[0]["raw_data"]["action"] == "FAILED_LOGIN"
    assert parsed[0]["mitre_technique"] == "T1110"
    assert parsed[1]["raw_data"]["action"] == "SUCCESS_LOGIN"
    assert parsed[2]["raw_data"]["action"] == "SUDO_ACTIVITY"
    # Second pass with identical lines produces no duplicates
    assert parse_linux_auth_lines(lines, seen) == []

    watch_dir = tmp_path / "etc_watch"
    watch_dir.mkdir()
    conf = watch_dir / "app.conf"
    conf.write_text("mode=prod\n", encoding="utf-8")

    baselines: dict[str, str] = {}
    initialized = [False]
    assert collect_fim_telemetry([str(watch_dir)], baselines, initialized) == []
    assert initialized[0] is True

    conf.write_text("mode=tampered\n", encoding="utf-8")
    added = watch_dir / "extra.conf"
    added.write_text("x=1\n", encoding="utf-8")
    mod_events = collect_fim_telemetry([str(watch_dir)], baselines, initialized)
    assert all(e["event_type"] == "FILE_ACTIVITY" for e in mod_events)
    titles = {e["title"].split(":", 1)[0] for e in mod_events}
    assert titles == {"FILE_MODIFIED", "FILE_CREATED"}

    added.unlink()
    del_events = collect_fim_telemetry([str(watch_dir)], baselines, initialized)
    assert len(del_events) == 1
    assert del_events[0]["title"].startswith("FILE_DELETED:")


def test_collect_permitted_events_and_backend_permission_enforcement(tmp_path: Path) -> None:
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    (watch_dir / "a.txt").write_text("v1", encoding="utf-8")

    # Disabled categories must not collect FIM or Auth even if configured
    evs, status = collect_permitted_events(
        {"process_metadata": False, "auth_events": False, "network_metadata": False, "file_integrity": False, "usb_events": False},
        seen_keys=set(),
        seen_usb_ids=set(),
        fim_paths=[str(watch_dir)],
        fim_baselines={},
        fim_initialized=[False],
    )
    assert evs == []
    assert status["status"] == "DISABLED_BY_PERMISSION"

    client = TestClient(app)
    _, endpoint_id, agent_token = _setup_admin_and_enroll(client)

    hb = client.post(
        "/api/endpoints/heartbeat",
        headers={"X-Agent-Token": agent_token},
        json={
            "endpoint_id": endpoint_id,
            "hostname": "phase2-host",
            "lan_ip": "10.30.1.44",
            "agent_version": "APT-Sentinel-Endpoint-Agent-2.2",
            "cpu_usage": 14.5,
            "memory_usage": 41.2,
            "disk_usage": 33.0,
        },
    )
    assert hb.status_code == 200, hb.text
    hb_body = hb.json()
    assert hb_body["monitoringPermissions"]["auth_events"] is False
    assert hb_body["monitoringPermissions"]["file_integrity"] is False
    assert hb_body["monitoringPermissions"]["process_metadata"] is True

    # Attempt to send auth (disabled), fim (disabled), and process (enabled) events
    tel = client.post(
        "/api/telemetry/events",
        headers={"X-Agent-Token": agent_token},
        json={
            "endpoint_id": endpoint_id,
            "events": [
                {
                    "event_type": "AUTH_FAILED",
                    "category": "authentication",
                    "severity": "medium",
                    "source": "Endpoint",
                    "title": "Blocked Auth",
                    "description": "Blocked auth event test payload",
                },
                {
                    "event_type": "FILE_ACTIVITY",
                    "category": "file_integrity",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": "Blocked FIM",
                    "description": "Blocked FIM event test payload",
                },
                {
                    "event_type": "SUSPICIOUS_PROCESS",
                    "category": "process",
                    "severity": "high",
                    "source": "Endpoint",
                    "title": "Allowed Proc",
                    "description": "Permitted process event test payload",
                },
            ],
        },
    )
    assert tel.status_code == 200, tel.text
    tel_body = tel.json()
    assert tel_body["ingested"] == 1
    assert tel_body["skippedByPermission"] == 2


def test_agent_status_and_uninstall_cli_helpers(tmp_path: Path, capsys) -> None:
    state_file = tmp_path / "state.json"
    queue_db = tmp_path / "q.db"
    state_file.write_text(
        json.dumps(
            {
                "endpoint_id": "ep-test-123",
                "server": "http://127.0.0.1:8000",
                "enrolled_at": "2026-12-06T17:00:00Z",
                "monitoring_permissions": {"system_health": True, "usb_events": False},
            }
        ),
        encoding="utf-8",
    )
    OfflineEventQueue(db_path=queue_db).enqueue([{"event_type": "USB_DEVICE_CONNECTED", "category": "usb"}])
    rc = _print_agent_status(state_file, queue_db)
    assert rc == 0
    out = capsys.readouterr().out
    assert "ep-test-123" in out
    assert "1 buffered event(s)" in out
    assert "http://127.0.0.1:8000" in out

    rc_un = _uninstall_agent(state_file, queue_db)
    assert rc_un == 0
    assert not state_file.exists()
    assert not queue_db.exists()
