"""Advanced IP Address Intelligence, Approximate Geolocation, MAC Vendor & ARP Table Service.

Strictly uses Python's `ipaddress` module for address property classification.
Never sends private, loopback, link-local, multicast, or reserved IPs to external GeoIP services.
"""

from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import httpx
import psutil
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import DiscoveredDevice, IpIntelligenceCache, ThreatIoc

# Curated IEEE OUI prefixes (first 3 bytes uppercase colon-separated) for authorized LAN device identification.
OUI_VENDORS: Dict[str, str] = {
    "00:0C:29": "VMware Virtual NIC",
    "00:50:56": "VMware Virtual NIC",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "AC:BC:32": "Apple",
    "F0:18:98": "Apple",
    "00:25:9C": "Cisco-Linksys",
    "00:1B:21": "Intel Corporate",
    "3C:97:0E": "Intel / Wistron (Laptop)",
    "48:2A:E3": "Intel / Wistron",
    "5C:80:B6": "Intel Corporate",
    "80:86:F2": "Intel Corporate",
    "94:E6:F7": "Intel Corporate",
    "A4:C4:94": "Intel Corporate",
    "D4:3D:7E": "Micro-Star / Realtek",
    "00:E0:4C": "Realtek Semiconductor",
    "52:54:00": "QEMU / KVM Virtual NIC",
    "10:62:E5": "HP Inc.",
    "1C:C1:DE": "Hewlett Packard",
    "3C:D9:2B": "Hewlett Packard",
    "40:B0:34": "Hewlett Packard",
    "58:20:B1": "HP Inc.",
    "94:57:A5": "Hewlett Packard",
    "DC:4A:3E": "HP Inc.",
    "18:31:BF": "ASUSTek Computer",
    "2C:FD:A1": "ASUSTek Computer",
    "50:C7:BF": "TP-Link Technologies",
    "C0:25:E9": "TP-Link Technologies",
    "B0:BE:76": "TP-Link Technologies",
    "E8:94:F6": "TP-Link Technologies",
    "28:C6:8E": "Netgear",
    "A0:63:91": "Netgear",
    "74:83:C2": "Ubiquiti Networks",
    "F0:9F:C2": "Ubiquiti Networks",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "00:09:6B": "Lenovo / IBM",
    "28:D2:44": "LCFC (Lenovo)",
    "14:FE:B5": "Dell Inc.",
    "F8:B1:56": "Dell Inc.",
    "04:D6:AA": "Samsung Electronics",
    "8C:F5:A3": "Samsung Electronics",
    "CC:2D:83": "Samsung Electronics",
    "24:0A:C4": "Espressif IoT",
    "30:AE:A4": "Espressif IoT",
}

GEO_DISCLAIMER = (
    "Approximate IP geolocation (country/city/ASN level) is derived from network registry/GeoIP metadata "
    "and never identifies a specific individual or exact physical street address."
)

ARP_VISIBILITY_DISCLAIMER = (
    "Local ARP/neighbor tables reflect recently communicating Layer-2/Layer-3 neighbors on attached segments "
    "and do not guarantee visibility of every client connected to an upstream router or isolated VLAN."
)


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac.strip())
    if len(cleaned) != 12:
        return mac.strip().lower() or None
    return ":".join(cleaned[i : i + 2].lower() for i in range(0, 12, 2))


def lookup_mac_vendor(mac: Optional[str]) -> Optional[str]:
    norm = normalize_mac(mac)
    if not norm:
        return None
    prefix = norm[:8].upper()
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    try:
        first_octet = int(norm[:2], 16)
        if first_octet & 0x02:
            return "Locally Administered / Randomized MAC"
    except ValueError:
        pass
    return None


def classify_ip_address(raw_ip: str) -> Dict[str, Any]:
    """Classify an IPv4/IPv6 address strictly via Python's ipaddress module."""
    candidate = (raw_ip or "").strip()
    if "%" in candidate:
        # Strip IPv6 zone index (e.g. fe80::1%12) safely before parsing
        candidate = candidate.split("%", 1)[0]
    addr = ipaddress.ip_address(candidate)
    version = addr.version

    is_unspecified = bool(addr.is_unspecified)
    is_loopback = bool(addr.is_loopback)
    is_link_local = bool(addr.is_link_local)
    is_multicast = bool(addr.is_multicast)
    is_reserved = bool(addr.is_reserved)
    is_private = bool(addr.is_private)
    is_global = bool(addr.is_global)

    if is_unspecified:
        classification = "Unspecified"
        scope_label = "Unspecified"
        geo_status = "Unspecified Address – No Public Geolocation"
    elif is_loopback:
        classification = "Loopback"
        scope_label = "Localhost"
        geo_status = "Localhost"
    elif is_link_local:
        classification = "Link-local"
        scope_label = "LAN"
        geo_status = "Link-Local"
    elif is_multicast:
        classification = "Multicast"
        scope_label = "Multicast"
        geo_status = "Multicast Address – No Public Geolocation"
    elif is_reserved:
        classification = "Reserved"
        scope_label = "Reserved"
        geo_status = "Reserved Address – No Public Geolocation"
    elif version == 4:
        if is_private:
            classification = "Private IPv4"
            scope_label = "LAN"
            geo_status = "Private Network – No Public Geolocation"
        elif is_global:
            classification = "Public IPv4"
            scope_label = "WAN"
            geo_status = "Eligible for Public Geolocation"
        else:
            classification = "Reserved"
            scope_label = "Reserved"
            geo_status = "Non-Global IPv4 – No Public Geolocation"
    else:
        # IPv6
        if is_private:
            classification = "IPv6 Unique-Local"
            scope_label = "LAN"
            geo_status = "Private Network – No Public Geolocation"
        elif is_global:
            classification = "IPv6 Global"
            scope_label = "WAN"
            geo_status = "Eligible for Public Geolocation"
        else:
            classification = "Reserved"
            scope_label = "Reserved"
            geo_status = "Non-Global IPv6 – No Public Geolocation"

    is_public = classification in ("Public IPv4", "IPv6 Global")

    return {
        "ipAddress": str(addr),
        "ipVersion": version,
        "classification": classification,
        "isPrivate": is_private and not is_loopback and not is_link_local,
        "isPublic": is_public,
        "isLoopback": is_loopback,
        "isLinkLocal": is_link_local,
        "isMulticast": is_multicast,
        "isReserved": is_reserved,
        "isUnspecified": is_unspecified,
        "scopeLabel": scope_label,
        "geoStatus": geo_status,
    }


def classify_communication_scope(src_ip: Optional[str], dst_ip: Optional[str]) -> Dict[str, Any]:
    """Classify LAN/WAN/Localhost communication between source and destination IP."""
    src_info = None
    dst_info = None
    if src_ip:
        try:
            src_info = classify_ip_address(src_ip)
        except ValueError:
            src_info = None
    if dst_ip:
        try:
            dst_info = classify_ip_address(dst_ip)
        except ValueError:
            dst_info = None

    src_cls = src_info["classification"] if src_info else None
    dst_cls = dst_info["classification"] if dst_info else None

    if (src_info and src_info["isLoopback"]) or (dst_info and dst_info["isLoopback"]):
        return {
            "scope": "LOCALHOST",
            "flowType": "Localhost",
            "srcClassification": src_cls,
            "dstClassification": dst_cls,
        }
    if (src_info and src_info["isMulticast"]) or (dst_info and dst_info["isMulticast"]):
        return {
            "scope": "LAN",
            "flowType": "Multicast",
            "srcClassification": src_cls,
            "dstClassification": dst_cls,
        }
    if (src_info and src_info["isLinkLocal"]) or (dst_info and dst_info["isLinkLocal"]):
        return {
            "scope": "LAN",
            "flowType": "Link-Local",
            "srcClassification": src_cls,
            "dstClassification": dst_cls,
        }

    src_pub = bool(src_info and src_info["isPublic"])
    dst_pub = bool(dst_info and dst_info["isPublic"])
    src_priv = bool(src_info and src_info["isPrivate"])
    dst_priv = bool(dst_info and dst_info["isPrivate"])

    if src_priv and dst_priv:
        flow_type = "Private-to-Private"
        scope = "LAN"
    elif src_priv and dst_pub:
        flow_type = "Private-to-Public"
        scope = "WAN"
    elif src_pub and dst_priv:
        flow_type = "Public-to-Private"
        scope = "WAN"
    elif src_pub and dst_pub:
        flow_type = "Public-to-Public"
        scope = "WAN"
    elif src_pub or dst_pub:
        flow_type = "WAN"
        scope = "WAN"
    elif src_priv or dst_priv:
        flow_type = "LAN"
        scope = "LAN"
    else:
        flow_type = "Unknown"
        scope = "UNKNOWN"

    return {
        "scope": scope,
        "flowType": flow_type,
        "srcClassification": src_cls,
        "dstClassification": dst_cls,
    }


def _lookup_local_geoip2(ip_str: str) -> Optional[Dict[str, Any]]:
    settings = get_settings()
    city_path = settings.geoip_city_db_path.strip()
    asn_path = settings.geoip_asn_db_path.strip()
    if not city_path and not asn_path:
        return None
    try:
        import geoip2.database  # type: ignore
    except ImportError:
        return None

    result: Dict[str, Any] = {}
    try:
        if city_path and Path(city_path).is_file():
            with geoip2.database.Reader(city_path) as reader:
                resp = reader.city(ip_str)
                result["country"] = resp.country.name
                result["region"] = resp.subdivisions.most_specific.name if resp.subdivisions else None
                result["city"] = resp.city.name
                result["latitude"] = resp.location.latitude
                result["longitude"] = resp.location.longitude
                result["provider"] = "MaxMind GeoLite2 City (Local)"
        if asn_path and Path(asn_path).is_file():
            with geoip2.database.Reader(asn_path) as reader:
                resp = reader.asn(ip_str)
                result["asn"] = f"AS{resp.autonomous_system_number}" if resp.autonomous_system_number else None
                result["organization"] = resp.autonomous_system_organization
                result["isp"] = resp.autonomous_system_organization
    except Exception:
        return result or None
    return result or None


async def _lookup_public_geoip_api(ip_str: str) -> Optional[Dict[str, Any]]:
    settings = get_settings()
    if not settings.allow_public_geoip_api:
        return None
    # Guard again using ipaddress before any external request
    info = classify_ip_address(ip_str)
    if not info["isPublic"]:
        return None
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(f"https://ipwho.is/{ip_str}")
            if resp.status_code != 200:
                return None
            data = resp.json()
            if not isinstance(data, dict) or data.get("success") is False:
                return None
            conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
            return {
                "country": data.get("country"),
                "region": data.get("region"),
                "city": data.get("city"),
                "latitude": data.get("latitude"),
                "longitude": data.get("longitude"),
                "isp": conn.get("isp") or data.get("isp"),
                "asn": f"AS{conn.get('asn')}" if conn.get("asn") else None,
                "organization": conn.get("org") or conn.get("isp"),
                "provider": "ipwho.is (Approximate Public GeoIP)",
            }
    except Exception:
        return None


async def get_ip_intelligence(db: Session, raw_ip: str, *, force_refresh: bool = False) -> Dict[str, Any]:
    """Return full IP intelligence with strict private/loopback/link-local isolation and DB caching."""
    classified = classify_ip_address(raw_ip)
    ip_str = classified["ipAddress"]

    ioc = (
        db.query(ThreatIoc)
        .filter(ThreatIoc.indicator_type == "ip", ThreatIoc.indicator_value == ip_str)
        .first()
    )
    ioc_rep = ioc.reputation if ioc else "unknown"

    cached = db.query(IpIntelligenceCache).filter(IpIntelligenceCache.ip_address == ip_str).first()
    now = datetime.now(timezone.utc)
    if (
        cached
        and not force_refresh
        and cached.last_checked_at
        and (now - (cached.last_checked_at.replace(tzinfo=timezone.utc) if cached.last_checked_at.tzinfo is None else cached.last_checked_at))
        < timedelta(hours=24)
    ):
        return _serialize_ip_intel(cached, ioc_context=ioc.threat_context if ioc else None)

    geo: Dict[str, Any] = {
        "country": None,
        "region": None,
        "city": None,
        "latitude": None,
        "longitude": None,
        "isp": None,
        "asn": None,
        "organization": None,
        "geoStatus": classified["geoStatus"],
        "provider": "None",
    }

    abuse_score: Optional[int] = None
    reputation = ioc_rep
    raw_meta: Dict[str, Any] = {
        "disclaimer": GEO_DISCLAIMER,
        "iocMatch": bool(ioc),
        "iocContext": ioc.threat_context if ioc else None,
    }

    if classified["isPublic"]:
        local_geo = _lookup_local_geoip2(ip_str)
        if local_geo:
            geo.update({k: v for k, v in local_geo.items() if v is not None})
            geo["geoStatus"] = "Approximate Geolocation (Local GeoIP2 DB)"
        else:
            api_geo = await _lookup_public_geoip_api(ip_str)
            if api_geo:
                geo.update({k: v for k, v in api_geo.items() if v is not None})
                geo["geoStatus"] = "Approximate Geolocation (Public Registry Lookup)"
            else:
                geo["geoStatus"] = "Public IP – Configure GEOIP_CITY_DB_PATH or ALLOW_PUBLIC_GEOIP_API=true for geolocation"

        settings = get_settings()
        if settings.abuseipdb_api_key.strip():
            try:
                async with httpx.AsyncClient(timeout=4.5) as client:
                    ab_resp = await client.get(
                        "https://api.abuseipdb.com/api/v2/check",
                        params={"ipAddress": ip_str, "maxAgeInDays": "90"},
                        headers={"Key": settings.abuseipdb_api_key.strip(), "Accept": "application/json"},
                    )
                    if ab_resp.status_code == 200:
                        ab_data = ab_resp.json().get("data") or {}
                        abuse_score = int(ab_data.get("abuseConfidenceScore") or 0)
                        raw_meta["abuseipdb"] = {
                            "totalReports": ab_data.get("totalReports"),
                            "usageType": ab_data.get("usageType"),
                            "domain": ab_data.get("domain"),
                        }
                        if not geo.get("isp") and ab_data.get("isp"):
                            geo["isp"] = ab_data.get("isp")
                        if abuse_score >= 60:
                            reputation = "malicious"
                        elif abuse_score >= 25 and reputation == "unknown":
                            reputation = "suspicious"
            except Exception:
                pass
    else:
        # Strict rule: Private, Loopback, Link-Local never queried externally
        raw_meta["externalLookupBlocked"] = True

    if not cached:
        cached = IpIntelligenceCache(
            ip_address=ip_str,
            ip_version=classified["ipVersion"],
            classification=classified["classification"],
            is_private=classified["isPrivate"],
            is_public=classified["isPublic"],
            is_loopback=classified["isLoopback"],
            is_link_local=classified["isLinkLocal"],
            is_multicast=classified["isMulticast"],
            is_reserved=classified["isReserved"],
            is_unspecified=classified["isUnspecified"],
            scope_label=classified["scopeLabel"],
            geo_status=geo["geoStatus"],
            country=geo.get("country"),
            region=geo.get("region"),
            city=geo.get("city"),
            latitude=geo.get("latitude"),
            longitude=geo.get("longitude"),
            isp=geo.get("isp"),
            asn=geo.get("asn"),
            organization=geo.get("organization"),
            reputation=reputation,
            abuse_score=abuse_score,
            raw_metadata={**raw_meta, "provider": geo.get("provider")},
            last_checked_at=now,
        )
        db.add(cached)
    else:
        cached.classification = classified["classification"]
        cached.scope_label = classified["scopeLabel"]
        cached.geo_status = geo["geoStatus"]
        cached.country = geo.get("country")
        cached.region = geo.get("region")
        cached.city = geo.get("city")
        cached.latitude = geo.get("latitude")
        cached.longitude = geo.get("longitude")
        cached.isp = geo.get("isp")
        cached.asn = geo.get("asn")
        cached.organization = geo.get("organization")
        cached.reputation = reputation
        cached.abuse_score = abuse_score
        cached.raw_metadata = {**raw_meta, "provider": geo.get("provider")}
        cached.last_checked_at = now
    db.commit()
    db.refresh(cached)
    return _serialize_ip_intel(cached, ioc_context=ioc.threat_context if ioc else None)


def _serialize_ip_intel(row: IpIntelligenceCache, *, ioc_context: Optional[str] = None) -> Dict[str, Any]:
    return {
        "ipAddress": row.ip_address,
        "ipVersion": row.ip_version,
        "classification": row.classification,
        "isPrivate": row.is_private,
        "isPublic": row.is_public,
        "isLoopback": row.is_loopback,
        "isLinkLocal": row.is_link_local,
        "isMulticast": row.is_multicast,
        "isReserved": row.is_reserved,
        "isUnspecified": row.is_unspecified,
        "scopeLabel": row.scope_label,
        "geoStatus": row.geo_status,
        "approximateGeolocation": {
            "country": row.country,
            "region": row.region,
            "city": row.city,
            "latitude": row.latitude,
            "longitude": row.longitude,
            "isp": row.isp,
            "asn": row.asn,
            "organization": row.organization,
            "isApproximate": True,
        }
        if row.is_public and (row.country or row.city or row.isp or row.asn)
        else None,
        "reputation": row.reputation,
        "abuseScore": row.abuse_score,
        "iocContext": ioc_context or (row.raw_metadata or {}).get("iocContext"),
        "metadata": row.raw_metadata or {},
        "disclaimer": GEO_DISCLAIMER,
        "lastCheckedAt": row.last_checked_at.isoformat() if row.last_checked_at else None,
    }


def collect_local_arp_neighbors() -> List[Dict[str, Any]]:
    """Read authorized local ARP / neighbor cache without external probing."""
    entries: List[Dict[str, Any]] = []
    system_name = platform.system().lower()
    seen_ips: set[str] = set()

    # Map local interface IPs -> adapter names
    iface_by_ip: Dict[str, str] = {}
    try:
        for iface, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                    iface_by_ip[a.address.split("%", 1)[0]] = iface
    except Exception:
        pass

    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=6, check=False)
        current_iface = None
        for raw_line in (proc.stdout or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            hdr = re.search(r"Interface:\s+([0-9a-fA-F.:]+)", line)
            if hdr:
                iface_ip = hdr.group(1)
                current_iface = iface_by_ip.get(iface_ip) or iface_ip
                continue
            if system_name == "windows":
                m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
                if m:
                    ip_str, mac_raw, arp_type = m.group(1), m.group(2), m.group(3).lower()
                    if arp_type == "invalid":
                        continue
                    try:
                        cls = classify_ip_address(ip_str)
                    except ValueError:
                        continue
                    if cls["isMulticast"] or ip_str.endswith(".255"):
                        continue
                    mac = normalize_mac(mac_raw)
                    if ip_str in seen_ips:
                        continue
                    seen_ips.add(ip_str)
                    entries.append(
                        {
                            "ipAddress": ip_str,
                            "macAddress": mac,
                            "vendor": lookup_mac_vendor(mac),
                            "interfaceName": current_iface,
                            "networkClassification": cls["classification"],
                            "arpType": arp_type,
                            "discoverySource": "arp",
                        }
                    )
            else:
                m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{17})", line)
                if m:
                    ip_str, mac_raw = m.group(1), m.group(2)
                    try:
                        cls = classify_ip_address(ip_str)
                    except ValueError:
                        continue
                    mac = normalize_mac(mac_raw)
                    if ip_str in seen_ips:
                        continue
                    seen_ips.add(ip_str)
                    entries.append(
                        {
                            "ipAddress": ip_str,
                            "macAddress": mac,
                            "vendor": lookup_mac_vendor(mac),
                            "interfaceName": current_iface,
                            "networkClassification": cls["classification"],
                            "arpType": "dynamic",
                            "discoverySource": "arp",
                        }
                    )
    except Exception:
        pass
    return entries


def sync_arp_devices_to_db(db: Session) -> List[Dict[str, Any]]:
    """Synchronize local ARP table into discovered_devices and update states accurately."""
    now = datetime.now(timezone.utc)
    arp_rows = collect_local_arp_neighbors()
    active_ips = {r["ipAddress"] for r in arp_rows}

    existing_rows = db.query(DiscoveredDevice).all()
    by_ip = {d.ip_address: d for d in existing_rows}

    for entry in arp_rows:
        ip_str = entry["ipAddress"]
        dev = by_ip.get(ip_str)
        if dev is None:
            dev = DiscoveredDevice(
                ip_address=ip_str,
                mac_address=entry.get("macAddress"),
                hostname=None,
                vendor=entry.get("vendor"),
                interface_name=entry.get("interfaceName"),
                network_classification=entry.get("networkClassification") or "Private IPv4",
                device_state="currently_observed",
                discovery_source="arp",
                packet_count=0,
                bytes_transferred=0,
                first_seen=now,
                last_seen=now,
            )
            db.add(dev)
            by_ip[ip_str] = dev
        else:
            if entry.get("macAddress"):
                dev.mac_address = entry["macAddress"]
            if entry.get("vendor"):
                dev.vendor = entry["vendor"]
            if entry.get("interfaceName"):
                dev.interface_name = entry["interfaceName"]
            dev.device_state = "currently_observed"
            dev.last_seen = now

    for dev in existing_rows:
        if dev.ip_address not in active_ips and dev.device_state == "currently_observed":
            last_seen = dev.last_seen.replace(tzinfo=timezone.utc) if dev.last_seen.tzinfo is None else dev.last_seen
            if (now - last_seen) > timedelta(minutes=5):
                dev.device_state = "previously_observed"

    db.commit()
    return list_discovered_devices(db)


def list_discovered_devices(db: Session) -> List[Dict[str, Any]]:
    rows = db.query(DiscoveredDevice).order_by(DiscoveredDevice.last_seen.desc()).all()
    return [
        {
            "id": r.id,
            "ipAddress": r.ip_address,
            "macAddress": r.mac_address,
            "hostname": r.hostname,
            "vendor": r.vendor or (lookup_mac_vendor(r.mac_address) if r.mac_address else None),
            "interfaceName": r.interface_name,
            "networkClassification": r.network_classification,
            "deviceState": r.device_state,
            "discoverySource": r.discovery_source,
            "packetCount": r.packet_count,
            "bytesTransferred": r.bytes_transferred,
            "firstSeen": r.first_seen.isoformat() if r.first_seen else None,
            "lastSeen": r.last_seen.isoformat() if r.last_seen else None,
        }
        for r in rows
    ]
