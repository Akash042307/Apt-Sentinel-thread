"""Module 1: Secure Public IP Detection, Reverse Proxy Verification, Consent Gate & Anomaly Analysis."""

from datetime import datetime, timedelta, timezone
import ipaddress
import secrets
from typing import Any, Dict, List, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import SecurityAlert, ThreatIoc, User, VisitorIpRecord
from ..websocket.manager import ws_manager
from .audit_service import record_audit_log
from .detection_service import process_event_through_pipeline
from .ip_intelligence_service import GEO_DISCLAIMER, classify_ip_address, get_ip_intelligence

PRIVACY_NOTICE_TEXT = (
    "Privacy Notice: APT Sentinel detects your HTTP connection IP address and approximate country, city, and ISP "
    "strictly for cybersecurity monitoring and anomalous access detection. An IP address provides approximate "
    "network routing/registry location only and NEVER identifies an individual person or exact physical street address. "
    "Your IP record is stored in PostgreSQL only after you grant explicit consent below."
)


def _is_trusted_proxy(peer_ip: str) -> bool:
    settings = get_settings()
    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    return any(peer_addr in net for net in settings.trusted_proxy_networks)


def extract_client_ip_secure(request: Request) -> Dict[str, Any]:
    """Extract visitor IP securely: never trust X-Forwarded-For / X-Real-IP unless peer is a configured trusted proxy."""
    direct_peer = (request.client.host if request.client and request.client.host else "127.0.0.1").split("%", 1)[0].strip()
    try:
        direct_peer = str(ipaddress.ip_address(direct_peer))
    except ValueError:
        direct_peer = "127.0.0.1"

    xff = (request.headers.get("x-forwarded-for") or "").strip()
    x_real_ip = (request.headers.get("x-real-ip") or "").strip()
    has_forwarded_headers = bool(xff or x_real_ip)
    trusted = _is_trusted_proxy(direct_peer)

    if not trusted:
        # Ignore arbitrary/untrusted forwarded headers to prevent IP spoofing
        return {
            "detectedIp": direct_peer,
            "directPeerIp": direct_peer,
            "viaTrustedProxy": False,
            "ignoredSpoofedHeaders": has_forwarded_headers,
            "proxyHopChain": [],
        }

    # Peer is an explicitly trusted reverse proxy: walk X-Forwarded-For right-to-left skipping trusted proxy hops
    hops: List[str] = []
    if xff:
        for part in xff.split(","):
            cand = part.strip().split("%", 1)[0]
            try:
                hops.append(str(ipaddress.ip_address(cand)))
            except ValueError:
                continue

    if hops:
        for hop in reversed(hops):
            if not _is_trusted_proxy(hop):
                return {
                    "detectedIp": hop,
                    "directPeerIp": direct_peer,
                    "viaTrustedProxy": True,
                    "ignoredSpoofedHeaders": False,
                    "proxyHopChain": hops,
                }
        return {
            "detectedIp": hops[0],
            "directPeerIp": direct_peer,
            "viaTrustedProxy": True,
            "ignoredSpoofedHeaders": False,
            "proxyHopChain": hops,
        }

    if x_real_ip:
        try:
            real_ip = str(ipaddress.ip_address(x_real_ip.split("%", 1)[0]))
            return {
                "detectedIp": real_ip,
                "directPeerIp": direct_peer,
                "viaTrustedProxy": True,
                "ignoredSpoofedHeaders": False,
                "proxyHopChain": [real_ip],
            }
        except ValueError:
            pass

    return {
        "detectedIp": direct_peer,
        "directPeerIp": direct_peer,
        "viaTrustedProxy": True,
        "ignoredSpoofedHeaders": False,
        "proxyHopChain": [],
    }


def evaluate_visitor_ip_anomalies(
    db: Session,
    *,
    ip_address: str,
    country: Optional[str],
    isp: Optional[str],
    ignored_spoofed_headers: bool,
    user: Optional[User],
    tenant_id: int,
) -> Dict[str, Any]:
    """Detect unusual IP changes, untrusted proxy header spoofing, Threat IOC matches, and rapid IP hopping."""
    reasons: List[str] = []
    risk_score = 5
    severity = "LOW"

    if ignored_spoofed_headers:
        reasons.append("Untrusted X-Forwarded-For / X-Real-IP header ignored (potential IP spoofing attempt).")
        risk_score += 45
        severity = "HIGH"

    ioc = (
        db.query(ThreatIoc)
        .filter(ThreatIoc.indicator_type == "ip", ThreatIoc.indicator_value == ip_address)
        .first()
    )
    if ioc and ioc.reputation in ("malicious", "suspicious"):
        reasons.append(f"Threat Intelligence match ({ioc.reputation}): {ioc.threat_context}")
        risk_score += 55 if ioc.reputation == "malicious" else 30
        severity = "CRITICAL" if ioc.reputation == "malicious" else ("HIGH" if severity != "CRITICAL" else severity)

    if user is not None:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        recent = (
            db.query(VisitorIpRecord)
            .filter(
                VisitorIpRecord.tenant_id == tenant_id,
                VisitorIpRecord.user_id == user.id,
                VisitorIpRecord.consent_granted.is_(True),
                VisitorIpRecord.detected_at >= cutoff,
            )
            .order_by(VisitorIpRecord.detected_at.desc())
            .limit(10)
            .all()
        )
        if recent:
            last = recent[0]
            if last.ip_address != ip_address:
                # Check if country or ISP changed rapidly within 2 hours
                last_ts = last.detected_at if last.detected_at.tzinfo else last.detected_at.replace(tzinfo=timezone.utc)
                minutes_since = (datetime.now(timezone.utc) - last_ts).total_seconds() / 60.0
                if country and last.country and country != last.country and minutes_since <= 120:
                    reasons.append(
                        f"Rapid country change from {last.country} ({last.ip_address}) to {country} ({ip_address}) within {int(minutes_since)}m."
                    )
                    risk_score += 45
                    severity = "HIGH" if severity not in ("CRITICAL",) else severity
                elif isp and last.isp and isp != last.isp and minutes_since <= 60:
                    reasons.append(f"Unusual ISP shift from '{last.isp}' to '{isp}' within {int(minutes_since)}m.")
                    risk_score += 25
                    if severity == "LOW":
                        severity = "MEDIUM"
                else:
                    reasons.append(f"New visitor IP {ip_address} observed (previous: {last.ip_address}).")
                    risk_score += 15
                    if severity == "LOW":
                        severity = "MEDIUM"

            distinct_ips = {r.ip_address for r in recent} | {ip_address}
            if len(distinct_ips) >= 4:
                reasons.append(f"Suspicious access pattern: {len(distinct_ips)} distinct IPs observed for account in 24h.")
                risk_score += 30
                if severity in ("LOW", "MEDIUM"):
                    severity = "HIGH"

    risk_score = min(100, risk_score if reasons else 5)
    if risk_score >= 80:
        severity = "CRITICAL"
    elif risk_score >= 55:
        severity = "HIGH"
    elif risk_score >= 25 and severity == "LOW":
        severity = "MEDIUM"

    return {
        "isSuspicious": bool(reasons),
        "anomalyReason": " | ".join(reasons) if reasons else None,
        "riskScore": risk_score,
        "severity": severity,
    }


def serialize_visitor_ip_record(r: VisitorIpRecord) -> Dict[str, Any]:
    return {
        "recordUid": r.record_uid,
        "ipAddress": r.ip_address,
        "directPeerIp": r.direct_peer_ip,
        "viaTrustedProxy": r.via_trusted_proxy,
        "ignoredSpoofedHeaders": r.ignored_spoofed_headers,
        "ipVersion": r.ip_version,
        "classification": r.classification,
        "scopeLabel": r.scope_label,
        "country": r.country,
        "city": r.city,
        "isp": r.isp,
        "asn": r.asn,
        "consentGranted": r.consent_granted,
        "consentVersion": r.consent_version,
        "consentTimestamp": r.consent_timestamp.isoformat() if r.consent_timestamp else None,
        "sessionLabel": r.session_label,
        "userAgent": r.user_agent,
        "isSuspicious": r.is_suspicious,
        "anomalyReason": r.anomaly_reason,
        "riskScore": r.risk_score,
        "severity": r.severity,
        "userEmail": r.user_email,
        "detectedAt": r.detected_at.isoformat() if r.detected_at else None,
    }


async def detect_visitor_ip_preview(
    db: Session,
    request: Request,
    current_user: User,
) -> Dict[str, Any]:
    """Detect visitor IP and approximate metadata without persisting until explicit consent is granted."""
    extracted = extract_client_ip_secure(request)
    ip_str = extracted["detectedIp"]
    intel = await get_ip_intelligence(db, ip_str)
    tid = getattr(current_user, "tenant_id", 1) or 1
    anomaly = evaluate_visitor_ip_anomalies(
        db,
        ip_address=ip_str,
        country=intel.get("country"),
        isp=intel.get("isp"),
        ignored_spoofed_headers=extracted["ignoredSpoofedHeaders"],
        user=current_user,
        tenant_id=tid,
    )

    return {
        "ipAddress": ip_str,
        "directPeerIp": extracted["directPeerIp"],
        "viaTrustedProxy": extracted["viaTrustedProxy"],
        "ignoredSpoofedHeaders": extracted["ignoredSpoofedHeaders"],
        "ipVersion": intel.get("ipVersion", 4),
        "classification": intel.get("classification", "Unknown"),
        "scopeLabel": intel.get("scopeLabel", "WAN"),
        "country": intel.get("country"),
        "city": intel.get("city"),
        "isp": intel.get("isp") or intel.get("organization"),
        "asn": intel.get("asn"),
        "geoStatus": intel.get("geoStatus"),
        "reputation": intel.get("reputation", "unknown"),
        "detectedAt": datetime.now(timezone.utc).isoformat(),
        "stored": False,
        "requiresConsent": True,
        "privacyNotice": PRIVACY_NOTICE_TEXT,
        "geoDisclaimer": GEO_DISCLAIMER,
        **anomaly,
    }


async def record_consented_visitor_ip(
    db: Session,
    request: Request,
    current_user: User,
    *,
    consent_granted: bool,
    consent_version: str = "v1.0",
    session_label: Optional[str] = None,
) -> Dict[str, Any]:
    """Store visitor IP record strictly after explicit consent and correlate anomalies with APT Threat Detection."""
    if not consent_granted:
        return {"stored": False, "reason": "Explicit consent is required before storing visitor IP information."}

    extracted = extract_client_ip_secure(request)
    ip_str = extracted["detectedIp"]
    intel = await get_ip_intelligence(db, ip_str)
    classified = classify_ip_address(ip_str)
    tid = getattr(current_user, "tenant_id", 1) or 1
    now = datetime.now(timezone.utc)

    anomaly = evaluate_visitor_ip_anomalies(
        db,
        ip_address=ip_str,
        country=intel.get("country"),
        isp=intel.get("isp"),
        ignored_spoofed_headers=extracted["ignoredSpoofedHeaders"],
        user=current_user,
        tenant_id=tid,
    )

    rec = VisitorIpRecord(
        record_uid=f"vip_{secrets.token_hex(6)}",
        ip_address=ip_str,
        direct_peer_ip=extracted["directPeerIp"],
        via_trusted_proxy=extracted["viaTrustedProxy"],
        ignored_spoofed_headers=extracted["ignoredSpoofedHeaders"],
        ip_version=classified["ipVersion"],
        classification=classified["classification"],
        scope_label=classified["scopeLabel"],
        country=intel.get("country"),
        city=intel.get("city"),
        isp=intel.get("isp") or intel.get("organization"),
        asn=intel.get("asn"),
        consent_granted=True,
        consent_version=consent_version[:32],
        consent_timestamp=now,
        session_label=(session_label or "")[:128] or None,
        user_agent=(request.headers.get("user-agent") or "")[:512] or None,
        is_suspicious=anomaly["isSuspicious"],
        anomaly_reason=anomaly["anomalyReason"],
        risk_score=anomaly["riskScore"],
        severity=anomaly["severity"],
        user_id=current_user.id,
        user_email=current_user.email,
        tenant_id=tid,
        detected_at=now,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    record_audit_log(
        db,
        actor_user_id=current_user.id,
        actor_name=current_user.full_name,
        actor_role=current_user.role.name if current_user.role else "Analyst",
        action="VISITOR_IP_CONSENTED_RECORD",
        target_type="visitor_ip",
        target_id=rec.record_uid,
        details=f"Recorded consented visitor IP {ip_str} ({rec.country or 'N/A'}, {rec.isp or 'N/A'}), suspicious={rec.is_suspicious}.",
        ip_address=ip_str,
    )

    created_alert: Optional[Dict[str, Any]] = None
    if rec.is_suspicious:
        sev_lower = rec.severity.lower()
        if sev_lower not in ("low", "medium", "high", "critical"):
            sev_lower = "medium"
        alert = SecurityAlert(
            alert_uid=f"ipmon_{secrets.token_hex(6)}",
            hostname=f"web-visitor ({current_user.email})",
            source="Python-Engine",
            event_type="SUSPICIOUS_IP_CHANGE" if not rec.ignored_spoofed_headers else "SPOOFED_FORWARDED_HEADER",
            category="network",
            severity=sev_lower,
            status="open",
            title=f"Suspicious Visitor IP Activity: {ip_str}",
            description=rec.anomaly_reason or f"Anomalous visitor IP {ip_str} detected.",
            source_ip=ip_str,
            username=current_user.email,
            risk_score=rec.risk_score,
            confidence=0.82,
            mitre_tactic="Initial Access",
            mitre_technique_id="T1078",
            tenant_id=tid,
            detected_at=now,
        )
        db.add(alert)
        db.commit()
        db.refresh(alert)
        pipe = process_event_through_pipeline(db, alert, {"off_hours_score": 0.5})
        created_alert = {
            "id": alert.alert_uid,
            "hostname": alert.hostname,
            "sourceIp": alert.source_ip,
            "eventType": alert.event_type,
            "severity": alert.severity,
            "title": alert.title,
            "description": alert.description,
            "status": alert.status,
            "detectedAt": alert.detected_at.isoformat(),
            "detectionsCount": len(pipe.get("detections", [])),
        }
        await ws_manager.broadcast("telemetry:alert", created_alert)

    return {
        "stored": True,
        "record": serialize_visitor_ip_record(rec),
        "alert": created_alert,
        "privacyNotice": PRIVACY_NOTICE_TEXT,
        "geoDisclaimer": GEO_DISCLAIMER,
    }
