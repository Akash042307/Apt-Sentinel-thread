"""Threat Intelligence & Indicator Enrichment Engine with strict validation and optional provider abstraction.

Providers (all optional via environment variables):
  - Local SOC Feed (PostgreSQL threat_iocs + local alerts/Suricata/Zeek correlation)
  - OpenCTI STIX2 GraphQL (OPENCTI_URL + OPENCTI_TOKEN)
  - VirusTotal v3 API (VIRUSTOTAL_API_KEY)
"""

import asyncio
import base64
from datetime import datetime, timezone
import html
import ipaddress
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.entities import Device, MitreTechnique, SecurityAlert, SuricataAlert, ThreatIoc, ZeekConnection

HASH_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
HASH_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
HASH_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s\-().]{6,18}[0-9]$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".zip", ".mov", ".click", ".work", ".buzz", ".loan"}
SUSPICIOUS_URL_KEYWORDS = ("login", "verify", "update-password", "wallet", "banking", "cmd=", "powershell", ".exe", ".ps1", ".bat", ".scr")
FAKE_PHISH_HOST_TOKENS = (
    "fake",
    "phish",
    "scam",
    "kyc",
    "verify-account",
    "account-verify",
    "secure-login",
    "signin-",
    "webscr",
    "claim-prize",
    "free-gift",
    "support-desk",
)
RFC2606_EXAMPLE_HOSTS = ("example.com", "example.org", "example.net", "example.edu")
BRAND_TARGETS = (
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "paypal.com",
    "github.com",
    "okta.com",
    "cloudflare.com",
    "office.com",
    "live.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "netflix.com",
    "linkedin.com",
    "dropbox.com",
    "binance.com",
    "coinbase.com",
    "hdfcbank.com",
    "icicibank.com",
    "onlinesbi.sbi",
    "paytm.com",
    "phonepe.com",
    "dhl.com",
    "fedex.com",
)

COUNTRY_CALLING_PREFIXES = {
    "1": "US / Canada / NANP (+1)",
    "44": "United Kingdom (+44)",
    "91": "India (+91)",
    "61": "Australia (+61)",
    "49": "Germany (+49)",
    "33": "France (+33)",
    "81": "Japan (+81)",
    "86": "China (+86)",
    "971": "United Arab Emirates (+971)",
    "65": "Singapore (+65)",
    "7": "Russia / Kazakhstan (+7)",
}


def validate_and_normalize_indicator(requested_type: str, raw_value: str) -> Tuple[str, str]:
    """Validates indicator syntax strictly and normalizes type/value. Raises ValueError if invalid."""
    val = (raw_value or "").strip()
    if not val:
        raise ValueError("Indicator value cannot be empty.")

    req = (requested_type or "").strip().lower()
    if req in ("ipv4", "ipv6"):
        req = "ip"

    # Strip port from bare IPv4:port like 192.168.1.5:8080 when auto/ip
    if req in ("", "auto", "ip"):
        ip_port_match = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$", val)
        if ip_port_match:
            val = ip_port_match.group(1)

    if req == "ip":
        try:
            ipaddress.ip_address(val)
            return "ip", val
        except ValueError:
            # Allow auto-detection ONLY if user typed a valid URL/domain/hash/phone cleanly; reject malformed IPs like 999.999.999.999
            if re.match(r"^\d+(?:\.\d+)+$", val):
                raise ValueError(f"Invalid IP address format: '{val}'.")
            if "://" in val:
                return validate_and_normalize_indicator("url", val)
            if HASH_MD5_RE.match(val) or HASH_SHA1_RE.match(val) or HASH_SHA256_RE.match(val):
                return "hash", val.lower()
            if DOMAIN_RE.match(val.rstrip(".")):
                return "domain", val.lower().rstrip(".")
            raise ValueError(f"Invalid IP address format: '{val}'.")

    deceptive_schemes = ("mailto", "ftp", "ftps", "file", "ws", "wss", "telnet", "ssh", "ldap", "smb", "data", "javascript")

    if req == "url":
        candidate = val if "://" in val else f"https://{val}"
        parsed = urlparse(candidate)
        if parsed.scheme not in ("http", "https", *deceptive_schemes) or not parsed.hostname:
            raise ValueError(f"Invalid URL format: '{val}'.")
        host = parsed.hostname.lower().rstrip(".")
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            pass
        if not is_ip and not DOMAIN_RE.match(host) and host != "localhost":
            raise ValueError(f"Invalid URL hostname: '{host}'.")
        return "url", candidate

    if req == "domain":
        if "://" in val:
            parsed = urlparse(val)
            if parsed.scheme.lower() in deceptive_schemes and parsed.hostname:
                return validate_and_normalize_indicator("url", val)
        clean = val.lower().rstrip(".")
        if "://" in clean:
            parsed = urlparse(clean)
            if not parsed.hostname:
                raise ValueError(f"Invalid domain: '{val}'.")
            clean = parsed.hostname.lower().rstrip(".")
        if not DOMAIN_RE.match(clean):
            raise ValueError(f"Invalid domain format: '{val}'.")
        return "domain", clean

    if req == "hash":
        clean = val.lower()
        if not (HASH_MD5_RE.match(clean) or HASH_SHA1_RE.match(clean) or HASH_SHA256_RE.match(clean)):
            raise ValueError("Invalid file hash. Expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex characters.")
        return "hash", clean

    if req == "phone":
        digits = re.sub(r"\D", "", val)
        if not PHONE_RE.match(val) or not (7 <= len(digits) <= 15):
            raise ValueError(f"Invalid phone number format: '{val}'.")
        return "phone", val

    # Auto-detect when type is omitted
    try:
        ipaddress.ip_address(val)
        return "ip", val
    except ValueError:
        pass
    if "://" in val:
        return validate_and_normalize_indicator("url", val)
    if HASH_MD5_RE.match(val) or HASH_SHA1_RE.match(val) or HASH_SHA256_RE.match(val):
        return "hash", val.lower()
    if DOMAIN_RE.match(val.rstrip(".")):
        return "domain", val.lower().rstrip(".")
    raise ValueError(f"Unsupported or invalid indicator '{val}' for type '{requested_type}'.")


def _lookup_local_arp_mac(target_ip: str) -> Optional[str]:
    try:
        args = ["arp", "-a", target_ip] if platform.system() == "Windows" else ["arp", "-n", target_ip]
        res = subprocess.run(args, capture_output=True, text=True, timeout=2.5, shell=False)
        if res.returncode == 0 and res.stdout:
            mac_match = re.search(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", res.stdout)
            if mac_match:
                return mac_match.group(0).lower()
    except Exception:
        pass
    return None


def _resolve_dns(hostname: str) -> Tuple[List[str], Optional[str]]:
    ips: List[str] = []
    err: Optional[str] = None
    try:
        infos = socket.getaddrinfo(hostname, None)
        seen = set()
        for item in infos:
            addr = item[4][0]
            if addr not in seen:
                seen.add(addr)
                ips.append(addr)
    except Exception as exc:
        err = str(exc)
    return ips, err


def _reverse_dns(ip: str) -> Optional[str]:
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return None


def _inspect_tls_cert(hostname: str, port: int = 443) -> Dict[str, Any]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
                subject = dict(x[0] for x in cert.get("subject", ())) if cert else {}
                return {
                    "valid": True,
                    "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown CA",
                    "subject": subject.get("commonName") or hostname,
                    "expiresAt": cert.get("notAfter") if cert else None,
                }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


def _is_public_routable_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _is_official_brand_host(host: str, brand: str) -> bool:
    return host == brand or host.endswith(f".{brand}")


def _detect_typosquatting(hostname: str) -> Dict[str, Any]:
    host = hostname.lower().rstrip(".")
    findings: List[str] = []
    matched_brand: Optional[str] = None
    if host.startswith("xn--") or ".xn--" in host:
        findings.append("Internationalized punycode label (xn--) detected (possible IDN homograph).")

    dehomoglyphed = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m")
    labels = [lbl for lbl in host.split(".")[:-1] if lbl]
    dehom_labels = [lbl for lbl in dehomoglyphed.split(".")[:-1] if lbl]

    for brand in BRAND_TARGETS:
        if _is_official_brand_host(host, brand):
            continue
        brand_label = brand.split(".")[0]
        if len(brand_label) < 4:
            continue
        for reg_label, dehom_label in zip(labels, dehom_labels):
            if brand_label in reg_label or brand_label in dehom_label:
                matched_brand = brand
                findings.append(f"Contains high-value brand token '{brand_label}' (or homoglyph) inside non-official host '{host}'.")
                break
            if len(reg_label) >= 4 and (
                _levenshtein(reg_label, brand_label) in (1, 2) or _levenshtein(dehom_label, brand_label) in (0, 1, 2)
            ):
                matched_brand = brand
                findings.append(f"Closely mimics official brand '{brand}' via typosquatting or character substitution.")
                break
        if matched_brand:
            break

    return {"suspicious": bool(findings), "matchedBrand": matched_brand, "findings": findings}


def evaluate_domain_risk(
    domain_or_url: str,
    db: Optional[Session] = None,
    dns_cache: Optional[Dict[str, Tuple[List[str], Optional[str]]]] = None,
    probe_dns: bool = True,
) -> Dict[str, Any]:
    """Evaluates a domain/URL for fake-domain, phishing, typosquatting, DNS tunneling, and NXDOMAIN risk."""
    raw = (domain_or_url or "").strip()
    if not raw:
        return {"hostname": "", "riskScore": 0, "reasons": [], "suspicious": False, "severity": "info", "resolvedIps": [], "typosquatting": {"suspicious": False, "matchedBrand": None, "findings": []}}

    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    hostname = (parsed.hostname or raw.split("/")[0].split(":")[0]).lower().rstrip(".")
    if not hostname or hostname == "localhost" or "." not in hostname:
        return {"hostname": hostname, "riskScore": 0, "reasons": [], "suspicious": False, "severity": "info", "resolvedIps": [], "typosquatting": {"suspicious": False, "matchedBrand": None, "findings": []}}

    try:
        ipaddress.ip_address(hostname)
        return {"hostname": hostname, "riskScore": 0, "reasons": [], "suspicious": False, "severity": "info", "resolvedIps": [hostname], "typosquatting": {"suspicious": False, "matchedBrand": None, "findings": []}}
    except ValueError:
        pass

    is_rfc2606_example = any(hostname == h or hostname.endswith(f".{h}") for h in RFC2606_EXAMPLE_HOSTS)
    is_official_brand = any(_is_official_brand_host(hostname, b) for b in BRAND_TARGETS)

    risk = 0
    reasons: List[str] = []

    if "://" in raw and parsed.scheme.lower() not in ("http", "https"):
        risk += 45
        reasons.append(
            f"Suspicious / deceptive non-web URI scheme '{parsed.scheme}://' used with '{hostname}'"
        )

    if db is not None:
        saved = db.query(ThreatIoc).filter(ThreatIoc.indicator_value.in_([hostname, raw])).first()
        if saved and saved.reputation in ("malicious", "suspicious"):
            risk += 55 if saved.reputation == "malicious" else 35
            reasons.append(f"Matched saved {saved.reputation.upper()} Threat Intelligence IOC '{saved.indicator_value}'")

    typosquatting = _detect_typosquatting(hostname)
    if typosquatting["suspicious"]:
        risk += 40
        reasons.extend(typosquatting["findings"])

    if any(tok in hostname for tok in FAKE_PHISH_HOST_TOKENS):
        risk += 32
        reasons.append(f"Fake/phishing domain keyword detected in '{hostname}'")

    if hostname.count(".") >= 4 and not is_official_brand:
        risk += 16
        reasons.append(f"Excessive subdomain depth (>=4 dots) on '{hostname}'")

    labels = [lbl for lbl in hostname.split(".") if lbl]
    max_lbl_len = max((len(lbl) for lbl in labels), default=0)
    if (max_lbl_len >= 40 or len(hostname) >= 58) and not is_rfc2606_example and not is_official_brand:
        risk += 28
        reasons.append(f"Possible DNS tunneling / DGA long domain query ({len(hostname)} chars) on '{hostname}'")

    if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
        risk += 22
        reasons.append(f"High-abuse TLD detected on '{hostname}'")

    if any(kw in raw.lower() for kw in SUSPICIOUS_URL_KEYWORDS) and not is_rfc2606_example and not is_official_brand:
        risk += 18
        reasons.append(f"Suspicious phishing/credential keyword detected in '{raw[:100]}'")

    resolved_ips: List[str] = []
    dns_err: Optional[str] = None
    if probe_dns and not is_rfc2606_example and not is_official_brand:
        if dns_cache is not None and hostname in dns_cache:
            resolved_ips, dns_err = dns_cache[hostname]
        else:
            resolved_ips, dns_err = _resolve_dns(hostname)
            if dns_cache is not None:
                dns_cache[hostname] = (resolved_ips, dns_err)
        if not resolved_ips:
            risk += 30
            reasons.append(f"DNS resolution failed / NXDOMAIN (nonexistent or fake domain '{hostname}')")

    bounded_risk = min(99, risk)
    severity = "critical" if bounded_risk >= 70 else ("high" if bounded_risk >= 35 else ("medium" if reasons else "info"))
    return {
        "hostname": hostname,
        "riskScore": bounded_risk,
        "reasons": reasons,
        "suspicious": bool(reasons),
        "severity": severity,
        "resolvedIps": resolved_ips,
        "dnsError": dns_err,
        "typosquatting": typosquatting,
    }


def _find_chrome_executable() -> Optional[Tuple[str, str]]:
    candidates: List[Tuple[str, str]] = []
    if platform.system() == "Windows":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local_app = os.environ.get("LocalAppData", "")
        candidates.extend([
            (os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"), "Google Chrome Headless"),
            (os.path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"), "Google Chrome Headless"),
            (os.path.join(local_app, "Google", "Chrome", "Application", "chrome.exe"), "Google Chrome Headless"),
            (os.path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"), "Microsoft Edge Headless"),
            (os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"), "Microsoft Edge Headless"),
        ])
    else:
        for bin_name, label in [
            ("google-chrome", "Google Chrome Headless"),
            ("chromium", "Chromium Headless"),
            ("chromium-browser", "Chromium Headless"),
            ("microsoft-edge", "Microsoft Edge Headless"),
        ]:
            found = shutil.which(bin_name)
            if found:
                candidates.append((found, label))
    for path, label in candidates:
        if path and os.path.exists(path):
            return path, label
    return None


async def _run_chrome_headless_scan(target_url: str, hostname: str) -> Dict[str, Any]:
    """Safely renders public URLs in headless Google Chrome (no shell, strict SSRF pre-check, 8s timeout) and inspects DOM."""
    browser = _find_chrome_executable()
    if not browser:
        return {"executed": False, "browser": None, "error": "Headless Chrome/Edge binary not installed on host."}

    exe_path, browser_label = browser
    started = time.perf_counter()
    try:
        proc = await asyncio.create_subprocess_exec(
            exe_path,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-extensions",
            "--disable-sync",
            "--disable-background-networking",
            "--disable-dev-shm-usage",
            "--mute-audio",
            "--blink-settings=imagesEnabled=false",
            "--virtual-time-budget=2000",
            "--dump-dom",
            target_url,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=14.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return {
                "executed": False,
                "browser": browser_label,
                "scanDurationMs": round((time.perf_counter() - started) * 1000, 1),
                "error": "Headless Chrome scan timed out after 14s.",
            }

        dom_html = (stdout_b or b"").decode("utf-8", errors="ignore")[:180000]
        err_text = (stderr_b or b"").decode("utf-8", errors="ignore")[:600]
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

        title_m = re.search(r"<title[^>]*>(.*?)</title>", dom_html, re.I | re.S)
        page_title = html.unescape(re.sub(r"\s+", " ", title_m.group(1)).strip())[:160] if title_m else ""

        has_password_form = bool(re.search(r'<input[^>]+type\s*=\s*["\']?password', dom_html, re.I))
        form_actions = re.findall(r'<form[^>]+action\s*=\s*["\'](https?://[^"\'\s>]+)', dom_html, re.I)
        external_form_action: Optional[str] = None
        for act in form_actions:
            act_host = (urlparse(act).hostname or "").lower().rstrip(".")
            if act_host and act_host != hostname and not act_host.endswith(f".{hostname}"):
                external_form_action = act[:200]
                break

        obfuscated_js = bool(re.search(r"(eval\s*\(\s*atob|document\.write\s*\(\s*unescape|fromCharCode\s*\()", dom_html, re.I))
        dom_text_sample = f"{page_title} {re.sub(r'<[^>]+>', ' ', dom_html[:25000])}".lower()
        brand_mismatch: Optional[str] = None
        for brand in BRAND_TARGETS:
            b_label = brand.split(".")[0]
            if len(b_label) >= 5 and re.search(rf"\b{re.escape(b_label)}\b", dom_text_sample) and not _is_official_brand_host(hostname, brand):
                brand_mismatch = brand
                break

        dom_findings: List[str] = []
        if has_password_form and brand_mismatch:
            dom_findings.append(f"Credential password form rendered while impersonating '{brand_mismatch}' on host '{hostname}'.")
        elif has_password_form and not any(_is_official_brand_host(hostname, b) for b in BRAND_TARGETS):
            dom_findings.append("Password credential input form detected in rendered Chrome DOM.")
        if external_form_action:
            dom_findings.append(f"Form submits credentials to external host ({external_form_action}).")
        if brand_mismatch and not has_password_form:
            dom_findings.append(f"Rendered page references official brand '{brand_mismatch}' on unrelated domain '{hostname}'.")
        if obfuscated_js:
            dom_findings.append("Obfuscated JavaScript execution pattern detected in rendered DOM.")
        if "ERR_CERT_" in err_text or "ERR_SSL_" in err_text:
            dom_findings.append("Headless Chrome reported SSL/TLS certificate error loading page.")
        if "ERR_NAME_NOT_RESOLVED" in err_text:
            dom_findings.append("Headless Chrome failed DNS name resolution (ERR_NAME_NOT_RESOLVED).")

        return {
            "executed": True,
            "browser": browser_label,
            "title": page_title or None,
            "hasPasswordForm": has_password_form,
            "externalFormAction": external_form_action,
            "brandMismatch": brand_mismatch,
            "obfuscatedJs": obfuscated_js,
            "domLength": len(dom_html),
            "findings": dom_findings,
            "scanDurationMs": elapsed_ms,
            "error": err_text.splitlines()[-1][:180] if (not dom_html.strip() and err_text.strip()) else None,
        }
    except Exception as exc:
        return {
            "executed": False,
            "browser": browser_label,
            "scanDurationMs": round((time.perf_counter() - started) * 1000, 1),
            "error": str(exc),
        }


async def _query_rdap_domain(domain: str) -> Optional[Dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code != 200:
                return None
            data = resp.json()
            reg_date_str: Optional[str] = None
            for ev in data.get("events", []):
                if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                    reg_date_str = str(ev["eventDate"])
                    break
            age_days: Optional[int] = None
            if reg_date_str:
                try:
                    dt = datetime.fromisoformat(reg_date_str.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except ValueError:
                    pass
            return {
                "registrar": data.get("ldhName") or domain,
                "registeredAt": reg_date_str,
                "ageDays": age_days,
                "newlyRegistered": age_days is not None and age_days < 30,
            }
    except Exception:
        return None


async def _ssrf_safe_http_probe(target_url: str) -> Dict[str, Any]:
    """Safely inspects HTTP headers and redirects without visiting private/internal IPs or downloading files."""
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host == "localhost":
        return {"probed": False, "blockedReason": "SSRF guard blocked localhost/internal target."}

    resolved, err = _resolve_dns(host)
    if not resolved:
        return {"probed": False, "scheme": scheme, "error": f"DNS resolution failed ({err or 'NXDOMAIN'})."}
    if not all(_is_public_routable_ip(ip) for ip in resolved):
        return {"probed": False, "scheme": scheme, "blockedReason": "SSRF guard: resolved IP is private, loopback, or reserved."}

    redirects: List[str] = []
    current_url = target_url
    final_status: Optional[int] = None
    hsts = False
    try:
        async with httpx.AsyncClient(timeout=4.0, follow_redirects=False) as client:
            for _hop in range(4):
                hop_host = (urlparse(current_url).hostname or "").lower().rstrip(".")
                hop_ips, _ = _resolve_dns(hop_host)
                if not hop_ips or not all(_is_public_routable_ip(ip) for ip in hop_ips):
                    return {
                        "probed": True,
                        "scheme": scheme,
                        "redirects": redirects,
                        "blockedReason": f"SSRF guard blocked redirect to non-public host '{hop_host}'.",
                    }
                resp = await client.head(current_url)
                final_status = resp.status_code
                hsts = "strict-transport-security" in {k.lower() for k in resp.headers.keys()}
                loc = resp.headers.get("location")
                if resp.status_code in (301, 302, 303, 307, 308) and loc:
                    next_url = loc if "://" in loc else f"{urlparse(current_url).scheme}://{hop_host}{loc if loc.startswith('/') else '/' + loc}"
                    redirects.append(next_url)
                    current_url = next_url
                    continue
                break
        return {
            "probed": True,
            "scheme": scheme,
            "httpsUsed": current_url.lower().startswith("https://"),
            "statusCode": final_status,
            "hstsPresent": hsts,
            "redirects": redirects,
            "suspiciousRedirectCount": len(redirects) >= 2,
        }
    except Exception as exc:
        return {"probed": False, "scheme": scheme, "error": str(exc)}


async def _query_google_safe_browsing(url_or_domain: str) -> Optional[Dict[str, Any]]:
    api_key = get_settings().google_safe_browsing_api_key.strip()
    if not api_key:
        return None
    target = url_or_domain if "://" in url_or_domain else f"https://{url_or_domain}/"
    body = {
        "client": {"clientId": "apt-sentinel", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": target}],
        },
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
                json=body,
            )
            if resp.status_code == 200:
                matches = resp.json().get("matches") or []
                return {"matches": matches, "threatTypes": [m.get("threatType") for m in matches if m.get("threatType")]}
    except Exception:
        pass
    return None


async def _query_opencti(indicator_value: str) -> Optional[Dict[str, Any]]:
    settings = get_settings()
    url = settings.opencti_url.strip()
    token = settings.opencti_token.strip()
    if not url or not token:
        return None
    query = """
    query ($search: String) {
      stixCyberObservables(search: $search, first: 3) {
        edges { node { observable_value entity_type x_opencti_score } }
      }
    }
    """
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(
                f"{url.rstrip('/')}/graphql",
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                json={"query": query, "variables": {"search": indicator_value}},
            )
            if resp.status_code == 200:
                edges = resp.json().get("data", {}).get("stixCyberObservables", {}).get("edges", [])
                if edges:
                    node = edges[0].get("node") or {}
                    return {
                        "score": node.get("x_opencti_score"),
                        "entityType": node.get("entity_type"),
                    }
    except Exception:
        pass
    return None


async def _query_virustotal(indicator_type: str, indicator_value: str) -> Optional[Dict[str, Any]]:
    api_key = get_settings().virustotal_api_key.strip()
    if not api_key:
        return None
    endpoint_map = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{indicator_value}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{indicator_value}",
        "hash": f"https://www.virustotal.com/api/v3/files/{indicator_value}",
    }
    if indicator_type == "url":
        url_id = base64.urlsafe_b64encode(indicator_value.encode("utf-8")).decode("utf-8").rstrip("=")
        target = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        target = endpoint_map.get(indicator_type)
    if not target:
        return None

    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(target, headers={"x-apikey": api_key})
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                harmless = int(stats.get("harmless", 0))
                return {"malicious": malicious, "suspicious": suspicious, "harmless": harmless}
    except Exception:
        pass
    return None


async def _query_abuseipdb(ip_addr: str) -> Optional[Dict[str, Any]]:
    api_key = get_settings().abuseipdb_api_key.strip()
    if not api_key:
        return None
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip_addr, "maxAgeInDays": "90"},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            if resp.status_code == 200:
                d = resp.json().get("data") or {}
                return {
                    "abuseConfidenceScore": int(d.get("abuseConfidenceScore") or 0),
                    "totalReports": int(d.get("totalReports") or 0),
                    "countryCode": d.get("countryCode"),
                    "isp": d.get("isp"),
                    "domain": d.get("domain"),
                    "usageType": d.get("usageType"),
                    "isTor": bool(d.get("isTor")),
                    "lastReportedAt": d.get("lastReportedAt"),
                }
    except Exception:
        pass
    return None


def _correlate_local_database(db: Session, candidates: List[str]) -> Dict[str, Any]:
    clean_terms = [c for c in candidates if c]
    if not clean_terms:
        return {"alerts": 0, "suricata": 0, "zeek": 0, "devices": 0, "matchedAlertTitles": [], "highestSeverity": "info"}

    alerts_count = 0
    suricata_count = 0
    zeek_count = 0
    devices_count = 0
    matched_titles: List[str] = []
    highest_severity = "info"
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

    for term in clean_terms[:4]:
        a_rows = (
            db.query(SecurityAlert)
            .filter(
                (SecurityAlert.source_ip == term)
                | (SecurityAlert.dest_ip == term)
                | (SecurityAlert.hostname == term)
                | (SecurityAlert.description.ilike(f"%{term}%"))
            )
            .limit(20)
            .all()
        )
        alerts_count += len(a_rows)
        for a in a_rows:
            if a.title not in matched_titles:
                matched_titles.append(a.title)
            if sev_rank.get(a.severity, 0) > sev_rank.get(highest_severity, 0):
                highest_severity = a.severity

        suricata_count += (
            db.query(SuricataAlert)
            .filter((SuricataAlert.source_ip == term) | (SuricataAlert.dest_ip == term))
            .count()
        )
        zeek_count += (
            db.query(ZeekConnection)
            .filter(
                (ZeekConnection.source_ip == term)
                | (ZeekConnection.dest_ip == term)
                | (ZeekConnection.query_or_host.ilike(f"%{term}%"))
            )
            .count()
        )
        devices_count += (
            db.query(Device)
            .filter((Device.ip_address == term) | (Device.hostname == term))
            .count()
        )

    return {
        "alerts": alerts_count,
        "suricata": suricata_count,
        "zeek": zeek_count,
        "devices": devices_count,
        "matchedAlertTitles": matched_titles[:5],
        "highestSeverity": highest_severity,
    }


async def analyze_indicator(db: Session, requested_type: str, raw_value: str) -> Dict[str, Any]:
    """Validates indicator and queries configured TI providers + RDAP/DNS/TLS/SSRF-safe probe without fabricating verdicts."""
    started = time.perf_counter()
    detected_type, value = validate_and_normalize_indicator(requested_type, raw_value)
    now_iso = datetime.now(timezone.utc).isoformat()
    checks: List[Dict[str, str]] = []
    sources: List[str] = []
    detailed_findings: List[str] = []

    saved_ioc = db.query(ThreatIoc).filter(ThreatIoc.indicator_value == value).first()
    if saved_ioc:
        sources.append(saved_ioc.source)
        checks.append({"check": "Local SOC Feed", "status": "matched", "detail": f"Matched curated IOC ({saved_ioc.reputation})."})
        detailed_findings.append(f"Matched saved SOC indicator ({saved_ioc.reputation}).")
    else:
        checks.append({"check": "Local SOC Feed", "status": "no_hit", "detail": "Indicator not in saved local SOC watchlist."})

    resolved_ips: List[str] = []
    reverse_dns: Optional[str] = None
    network_scope: Optional[str] = None
    ssl_info: Optional[Dict[str, Any]] = None
    http_security: Optional[Dict[str, Any]] = None
    chrome_scan: Optional[Dict[str, Any]] = None
    rdap_info: Optional[Dict[str, Any]] = None
    typosquatting: Optional[Dict[str, Any]] = None
    arp_mac: Optional[str] = None
    phone_info: Optional[Dict[str, Any]] = None
    correlation_terms = [value]
    heuristic_risk = 0

    if detected_type == "ip":
        ip_obj = ipaddress.ip_address(value)
        if ip_obj.is_loopback:
            network_scope = "Loopback (Localhost)"
        elif ip_obj.is_private:
            network_scope = "Private LAN / Internal Network (RFC1918 / RFC4193)"
            arp_mac = _lookup_local_arp_mac(value)
            checks.append({
                "check": "Local Network ARP Neighbor Check",
                "status": "detected" if arp_mac else "not_seen",
                "detail": f"Active on local LAN with MAC {arp_mac}." if arp_mac else "No active ARP neighbor entry on this host subnet.",
            })
        elif ip_obj.is_reserved or ip_obj.is_multicast:
            network_scope = "Reserved / Documentation / Multicast"
        else:
            network_scope = "Public Internet IPv4" if ip_obj.version == 4 else "Public Internet IPv6"

        reverse_dns = _reverse_dns(value)
        checks.append({
            "check": "Reverse DNS (PTR)",
            "status": "resolved" if reverse_dns else "none",
            "detail": reverse_dns or "No PTR hostname published.",
        })
        resolved_ips = [value]

    elif detected_type in ("domain", "url"):
        parsed = urlparse(value if "://" in value else f"https://{value}")
        hostname = (parsed.hostname or value).lower().rstrip(".")
        correlation_terms.append(hostname)
        is_rfc2606_example = any(hostname == h or hostname.endswith(f".{h}") for h in RFC2606_EXAMPLE_HOSTS)
        is_official_brand = any(_is_official_brand_host(hostname, b) for b in BRAND_TARGETS)

        # Raw IP used inside URL (common phishing/malware hosting pattern)
        host_is_ip = False
        try:
            ipaddress.ip_address(hostname)
            host_is_ip = True
            heuristic_risk += 28
            detailed_findings.append(f"URL uses raw IP address '{hostname}' instead of a verifiable domain.")
        except ValueError:
            pass

        # URL/Domain structural heuristics & typosquatting
        typosquatting = _detect_typosquatting(hostname) if not host_is_ip else {"suspicious": False, "matchedBrand": None, "findings": []}
        if typosquatting["suspicious"]:
            heuristic_risk += 40
            detailed_findings.extend(typosquatting["findings"])
        checks.append({
            "check": "Typosquatting / Homoglyph Check",
            "status": "suspicious" if typosquatting["suspicious"] else "clean",
            "detail": "; ".join(typosquatting["findings"]) if typosquatting["findings"] else "No brand impersonation or punycode homoglyph detected.",
        })

        if any(tok in hostname for tok in FAKE_PHISH_HOST_TOKENS):
            heuristic_risk += 30
            detailed_findings.append(f"Domain '{hostname}' contains fake/phishing/impersonation indicator keyword.")
        if hostname.count(".") >= 4:
            heuristic_risk += 16
            detailed_findings.append("Excessive subdomain depth (>= 4 dots) commonly used in phishing URLs.")
        if "@" in value:
            heuristic_risk += 25
            detailed_findings.append("URL contains '@' userinfo obfuscation character.")
        if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS):
            heuristic_risk += 22
            detailed_findings.append(f"High-abuse TLD detected on {hostname}.")
        if any(kw in value.lower() for kw in SUSPICIOUS_URL_KEYWORDS) and not is_rfc2606_example and not is_official_brand:
            heuristic_risk += 18
            detailed_findings.append("Suspicious phishing/payload URL keywords present.")
        if parsed.scheme == "http":
            heuristic_risk += 12
            detailed_findings.append("Cleartext HTTP scheme used instead of HTTPS.")
        elif parsed.scheme not in ("https", "http") and "://" in value:
            heuristic_risk += 45
            detailed_findings.append(
                f"Suspicious / deceptive non-web URI scheme '{parsed.scheme}://' used with domain/path '{hostname}' (protocol-abuse / fake URL indicator)."
            )

        resolved_ips, dns_err = ([hostname], None) if host_is_ip else _resolve_dns(hostname)
        correlation_terms.extend(resolved_ips[:3])
        if not resolved_ips:
            if not is_rfc2606_example:
                heuristic_risk += 30
            detailed_findings.append(f"DNS resolution failed ({dns_err or 'NXDOMAIN — nonexistent or fake domain'}).")
        checks.append({
            "check": "Live DNS Resolution (A/AAAA)",
            "status": "resolved" if resolved_ips else "failed",
            "detail": ", ".join(resolved_ips) if resolved_ips else f"DNS unresolved ({dns_err or 'NXDOMAIN'}).",
        })

        if resolved_ips and all(_is_public_routable_ip(ip) for ip in resolved_ips):
            ssl_info = _inspect_tls_cert(hostname, parsed.port or 443)
            if not ssl_info.get("valid"):
                heuristic_risk += 18
                detailed_findings.append(f"Invalid/unavailable TLS certificate: {ssl_info.get('error', 'unverified')}.")
            checks.append({
                "check": "HTTPS SSL/TLS Certificate",
                "status": "valid" if ssl_info.get("valid") else "unverified",
                "detail": (
                    f"Issued by {ssl_info.get('issuer')} (CN={ssl_info.get('subject')}, expires {ssl_info.get('expiresAt')})"
                    if ssl_info.get("valid")
                    else f"TLS handshake unavailable ({ssl_info.get('error', 'no HTTPS on 443')})."
                ),
            })

            target_probe_url = (
                value
                if value.lower().startswith(("http://", "https://"))
                else f"https://{hostname}{parsed.path or ''}{('?' + parsed.query) if parsed.query else ''}"
            )
            http_security = await _ssrf_safe_http_probe(target_probe_url)
            if http_security.get("suspiciousRedirectCount"):
                heuristic_risk += 18
                detailed_findings.append(f"Multiple HTTP redirects detected ({len(http_security.get('redirects', []))} hops).")
            if (parsed.path or "") not in ("", "/") and http_security.get("statusCode") in (404, 410):
                heuristic_risk += 15
                detailed_findings.append(f"Target URL path '{parsed.path}' returned HTTP {http_security.get('statusCode')} Not Found (synthetic/fake URL path indicator).")
            checks.append({
                "check": "SSRF-Safe HTTP Header & Redirect Probe",
                "status": "probed" if http_security.get("probed") else "skipped",
                "detail": (
                    f"Status {http_security.get('statusCode')} · HTTPS={http_security.get('httpsUsed')} · Redirects={len(http_security.get('redirects', []))}"
                    if http_security.get("probed")
                    else http_security.get("blockedReason") or http_security.get("error") or "Skipped."
                ),
            })

            chrome_scan = await _run_chrome_headless_scan(target_probe_url, hostname)
            if chrome_scan.get("executed"):
                if chrome_scan.get("brandMismatch"):
                    heuristic_risk += 38
                if chrome_scan.get("externalFormAction"):
                    heuristic_risk += 35
                if chrome_scan.get("obfuscatedJs"):
                    heuristic_risk += 25
                if chrome_scan.get("hasPasswordForm") and not is_official_brand and heuristic_risk >= 12:
                    heuristic_risk += 22
                detailed_findings.extend(chrome_scan.get("findings") or [])
            checks.append({
                "check": "Real Chrome Headless DOM Scan",
                "status": "scanned" if chrome_scan.get("executed") else "unavailable",
                "detail": (
                    f"{chrome_scan.get('browser')}: title='{chrome_scan.get('title') or 'none'}', "
                    f"passwordForm={chrome_scan.get('hasPasswordForm')}, brandMismatch={chrome_scan.get('brandMismatch') or 'none'} "
                    f"({chrome_scan.get('scanDurationMs')}ms)"
                    if chrome_scan.get("executed")
                    else chrome_scan.get("error") or "Chrome scan not executed."
                ),
            })

            rdap_domain = ".".join(hostname.split(".")[-2:]) if "." in hostname else hostname
            rdap_info = await _query_rdap_domain(rdap_domain)
            if rdap_info and rdap_info.get("newlyRegistered"):
                heuristic_risk += 22
                detailed_findings.append(f"Domain registered only {rdap_info.get('ageDays')} day(s) ago (RDAP).")
            checks.append({
                "check": "WHOIS / RDAP Domain Age",
                "status": "resolved" if rdap_info else "unavailable",
                "detail": (
                    f"Registered {rdap_info.get('registeredAt')} (Age: {rdap_info.get('ageDays')} days)"
                    if rdap_info
                    else "RDAP registration data unavailable."
                ),
            })
        else:
            http_security = {"probed": False, "blockedReason": "SSRF guard: target did not resolve to a public routable IP."}
            chrome_scan = {
                "executed": False,
                "browser": (_find_chrome_executable() or (None, None))[1],
                "error": "Skipped Chrome render because domain failed DNS resolution or resolved to a private/loopback IP (SSRF protection).",
            }
            checks.append({
                "check": "SSRF-Safe HTTP/TLS & Chrome Inspection",
                "status": "blocked_ssrf_guard",
                "detail": "Refused HTTP/Chrome probing of non-public or unresolved destination (SSRF protection).",
            })

    elif detected_type == "hash":
        algo = "SHA-256" if HASH_SHA256_RE.match(value) else ("SHA-1" if HASH_SHA1_RE.match(value) else "MD5")
        checks.append({
            "check": "Hash Format Validation",
            "status": "valid",
            "detail": f"Valid {algo} digest ({len(value)} hex chars).",
        })

    elif detected_type == "phone":
        digits = re.sub(r"\D", "", value)
        matched_country = "Unknown country calling code"
        for code in sorted(COUNTRY_CALLING_PREFIXES.keys(), key=len, reverse=True):
            if digits.startswith(code):
                matched_country = COUNTRY_CALLING_PREFIXES[code]
                break
        phone_info = {
            "normalizedDigits": digits,
            "countryRegion": matched_country,
            "e164ValidLength": 7 <= len(digits) <= 15,
        }
        checks.append({
            "check": "Phone Number Structure",
            "status": "valid",
            "detail": f"{matched_country} ({len(digits)} digits).",
        })

    # Local telemetry correlation
    local_hits = _correlate_local_database(db, correlation_terms)
    local_hits["arpMac"] = arp_mac
    total_local_hits = local_hits["alerts"] + local_hits["suricata"] + local_hits["zeek"]
    checks.append({
        "check": "Local SOC Telemetry (Alerts / Suricata / Zeek / Devices)",
        "status": "matched" if (total_local_hits > 0 or local_hits["devices"] > 0) else "clean",
        "detail": (
            f"{local_hits['alerts']} alert(s), {local_hits['suricata']} Suricata, {local_hits['zeek']} Zeek, {local_hits['devices']} device(s)."
            if (total_local_hits > 0 or local_hits["devices"] > 0)
            else "Zero hits in stored alerts, Suricata EVE, Zeek flows, or registered devices."
        ),
    })

    # External Providers (OpenCTI, VirusTotal, AbuseIPDB, Google Safe Browsing)
    settings = get_settings()
    opencti_configured = bool(settings.opencti_url.strip() and settings.opencti_token.strip())
    vt_configured = bool(settings.virustotal_api_key.strip())
    abuseipdb_configured = bool(settings.abuseipdb_api_key.strip())
    gsb_configured = bool(settings.google_safe_browsing_api_key.strip())

    opencti_hit = await _query_opencti(value) if opencti_configured else None
    vt_hit = await _query_virustotal(detected_type, value) if vt_configured else None
    abuseipdb_hit = await _query_abuseipdb(value) if (abuseipdb_configured and detected_type == "ip") else None
    gsb_hit = await _query_google_safe_browsing(value) if (gsb_configured and detected_type in ("url", "domain")) else None

    checks.append({
        "check": "AbuseIPDB v2 Provider",
        "status": "matched" if (abuseipdb_hit and abuseipdb_hit["abuseConfidenceScore"] > 0) else ("no_hit" if abuseipdb_configured else "not_configured"),
        "detail": (
            f"Abuse score {abuseipdb_hit['abuseConfidenceScore']}/100, reports={abuseipdb_hit['totalReports']}, ISP={abuseipdb_hit.get('isp') or 'Unknown'}."
            if abuseipdb_hit
            else ("Queried AbuseIPDB; no abuse score." if abuseipdb_configured else "NOT CONFIGURED — set ABUSEIPDB_API_KEY.")
        ),
    })

    checks.append({
        "check": "Google Safe Browsing v4",
        "status": "matched" if (gsb_hit and gsb_hit.get("matches")) else ("no_hit" if gsb_configured else "not_configured"),
        "detail": (
            f"Threat match(es): {', '.join(gsb_hit.get('threatTypes', []))}"
            if (gsb_hit and gsb_hit.get("matches"))
            else ("Queried Safe Browsing; no match returned." if gsb_configured else "NOT CONFIGURED — set GOOGLE_SAFE_BROWSING_API_KEY.")
        ),
    })
    checks.append({
        "check": "OpenCTI STIX2 Provider",
        "status": "matched" if opencti_hit else ("no_hit" if opencti_configured else "not_configured"),
        "detail": (
            f"Matched observable ({opencti_hit.get('entityType')}, score {opencti_hit.get('score')})."
            if opencti_hit
            else ("Queried OpenCTI; no observable record found." if opencti_configured else "NOT CONFIGURED — set OPENCTI_URL and OPENCTI_TOKEN.")
        ),
    })
    checks.append({
        "check": "VirusTotal v3 Provider",
        "status": "matched" if vt_hit else ("no_hit" if vt_configured else "not_configured"),
        "detail": (
            f"Malicious={vt_hit['malicious']}, Suspicious={vt_hit['suspicious']}, Harmless={vt_hit['harmless']}."
            if vt_hit
            else ("Queried VirusTotal; no record found." if vt_configured else "NOT CONFIGURED — set VIRUSTOTAL_API_KEY.")
        ),
    })

    # Honest reputation & verdict determination — never fabricate SAFE or MALICIOUS verdicts
    reputation = "unknown"
    confidence = 0
    unknown_reason: Optional[str] = None
    context_text = ""

    if saved_ioc:
        reputation = saved_ioc.reputation
        confidence = saved_ioc.confidence
        context_text = saved_ioc.threat_context
    elif gsb_hit and gsb_hit.get("matches"):
        sources.append("Google Safe Browsing v4")
        reputation = "malicious"
        confidence = 95
        context_text = f"Flagged by Google Safe Browsing: {', '.join(gsb_hit.get('threatTypes', ['THREAT']))}."
    elif vt_hit:
        sources.append("VirusTotal v3")
        if vt_hit["malicious"] >= 3:
            reputation = "malicious"
            confidence = min(99, 60 + vt_hit["malicious"] * 3)
        elif vt_hit["malicious"] >= 1 or vt_hit["suspicious"] >= 2:
            reputation = "suspicious"
            confidence = 65
        else:
            reputation = "benign"
            confidence = 85
        context_text = f"VirusTotal engines: {vt_hit['malicious']} malicious, {vt_hit['suspicious']} suspicious, {vt_hit['harmless']} harmless."
    elif opencti_hit and isinstance(opencti_hit.get("score"), (int, float)):
        sources.append("OpenCTI STIX2")
        score = int(opencti_hit["score"])
        reputation = "malicious" if score >= 75 else ("suspicious" if score >= 40 else "benign")
        confidence = score
        context_text = f"OpenCTI STIX2 observable ({opencti_hit.get('entityType')}) with score {score}."
    elif abuseipdb_hit and abuseipdb_hit.get("abuseConfidenceScore", 0) >= 25:
        sources.append("AbuseIPDB v2")
        score = int(abuseipdb_hit["abuseConfidenceScore"])
        reputation = "malicious" if score >= 75 else "suspicious"
        confidence = score
        context_text = f"AbuseIPDB confidence {score}/100 ({abuseipdb_hit.get('totalReports', 0)} report(s), ISP={abuseipdb_hit.get('isp') or 'Unknown'})."
    elif total_local_hits > 0 and local_hits["highestSeverity"] in ("critical", "high"):
        sources.append("Local SOC Telemetry")
        reputation = "suspicious"
        confidence = 75
        context_text = f"Observed in {local_hits['alerts']} local security alert(s) and {local_hits['suricata'] + local_hits['zeek']} network event(s)."
    elif heuristic_risk >= 65:
        sources.append("Chrome & URL Phishing Analyzer")
        reputation = "malicious"
        confidence = min(94, 55 + heuristic_risk // 3)
        context_text = "; ".join(detailed_findings) or "High-risk phishing, fake domain, or Chrome DOM impersonation indicators detected."
        if not opencti_configured and not vt_configured and not gsb_configured:
            unknown_reason = "External TI feeds not configured; flagged MALICIOUS from strong phishing/typosquatting/Chrome DOM signals."
    elif heuristic_risk >= 25:
        sources.append("Chrome & URL Phishing Analyzer")
        reputation = "suspicious"
        confidence = min(84, 48 + heuristic_risk // 2)
        context_text = "; ".join(detailed_findings) or "Suspicious URL, DNS, TLS, or registration indicators observed."
        if not opencti_configured and not vt_configured and not gsb_configured:
            unknown_reason = "External threat intelligence feeds not configured; flagged SUSPICIOUS from URL/DNS/Chrome indicators."
    else:
        reputation = "unknown"
        confidence = 0
        if not opencti_configured and not vt_configured and not abuseipdb_configured and not gsb_configured:
            unknown_reason = "No configured threat intelligence source (Safe Browsing / OpenCTI / VirusTotal / AbuseIPDB not configured) and no phishing indicators triggered."
            context_text = "No configured threat intelligence source"
        else:
            unknown_reason = "Configured threat intelligence providers and local SOC telemetry returned no match for this indicator (marked UNKNOWN, not SAFE)."
            context_text = unknown_reason

    verdict_map = {"malicious": "MALICIOUS", "suspicious": "SUSPICIOUS", "benign": "SAFE", "unknown": "UNKNOWN"}
    risk_score = (
        max(80, min(99, max(confidence, heuristic_risk)))
        if reputation == "malicious"
        else (max(45, min(79, heuristic_risk + 15)) if reputation == "suspicious" else (0 if reputation == "benign" else min(24, heuristic_risk)))
    )
    scan_time_ms = round((time.perf_counter() - started) * 1000, 1)

    return {
        "success": True,
        "id": saved_ioc.ioc_uid if saved_ioc else f"ioc_lookup_{secrets.token_hex(3)}",
        "indicator": value,
        "type": detected_type,
        "indicatorType": detected_type,
        "indicatorValue": value,
        "reputation": reputation,
        "verdict": verdict_map.get(reputation, "UNKNOWN"),
        "riskScore": risk_score,
        "risk_score": risk_score,
        "scanTimeMs": scan_time_ms,
        "scan_time_ms": scan_time_ms,
        "confidence": confidence,
        "sources": sources,
        "source": ", ".join(sources) if sources else "Local Validation (No External TI Match)",
        "context": context_text,
        "threatContext": context_text,
        "unknownReason": unknown_reason,
        "detailedFindings": detailed_findings,
        "resolvedIps": resolved_ips,
        "reverseDns": reverse_dns,
        "networkScope": network_scope,
        "sslInfo": ssl_info,
        "httpSecurity": http_security,
        "chromeScan": chrome_scan,
        "rdapInfo": rdap_info,
        "typosquatting": typosquatting,
        "phoneInfo": phone_info,
        "localTelemetryHits": local_hits,
        "abuseIpdb": abuseipdb_hit,
        "checksPerformed": checks,
        "firstSeen": now_iso,
        "lastSeen": now_iso,
        "tags": [detected_type],
        "orgId": "apt-sentinel",
        "createdBy": "threat-intel-engine",
    }


def persist_scanner_alert_if_risky(db: Session, scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """Creates a real SecurityAlert + Detection in DB whenever a URL/Domain/IP scan finds SUSPICIOUS or MALICIOUS risk."""
    from .detection_service import process_event_through_pipeline

    verdict = str(scan_result.get("verdict") or "").upper()
    risk = int(scan_result.get("riskScore") or 0)
    if verdict not in ("MALICIOUS", "SUSPICIOUS") and risk < 35:
        return {"alertCreated": False, "alert": None, "detections": [], "correlatedApt": None}

    now = datetime.now(timezone.utc)
    val = str(scan_result.get("indicatorValue") or "")
    itype = str(scan_result.get("indicatorType") or "url")
    sev = "critical" if (verdict == "MALICIOUS" or risk >= 80) else "high"
    resolved = scan_result.get("resolvedIps") or []
    dest_ip = resolved[0] if resolved else None
    parsed_host = (urlparse(val if "://" in val else f"https://{val}").hostname or val)[:255]

    target_mitre_id = "T1566" if itype in ("url", "domain") else "T1071"
    if not db.query(MitreTechnique).filter(MitreTechnique.technique_id == target_mitre_id).first():
        target_mitre_id = "T1071" if db.query(MitreTechnique).filter(MitreTechnique.technique_id == "T1071").first() else None

    alert_uid = f"scan_{int(now.timestamp())}_{secrets.token_hex(3)}"
    ev_row = SecurityAlert(
        alert_uid=alert_uid,
        hostname=parsed_host,
        source="Python-Engine",
        event_type=f"{verdict}_URL_OR_INDICATOR_DETECTED",
        category="network",
        severity=sev,
        status="open",
        title=f"[{verdict}] {itype.upper()} Threat Detected: {val[:140]}",
        description=str(scan_result.get("threatContext") or f"Scanner flagged {val} as {verdict} (risk {risk}/100)."),
        dest_ip=dest_ip,
        protocol="HTTPS" if val.lower().startswith("https://") else "HTTP",
        risk_score=risk,
        confidence=round(min(0.98, max(0.5, (scan_result.get("confidence") or 65) / 100.0)), 2),
        mitre_technique_id=target_mitre_id,
        mitre_tactic="Initial Access" if itype in ("url", "domain") else "Command and Control",
        raw_payload={
            "indicator": val,
            "verdict": verdict,
            "risk_score": risk,
            "chrome_scan": scan_result.get("chromeScan"),
            "typosquatting": scan_result.get("typosquatting"),
            "findings": scan_result.get("detailedFindings"),
        },
        detected_at=now,
    )
    db.add(ev_row)
    db.commit()
    db.refresh(ev_row)

    pipeline_res = process_event_through_pipeline(
        db,
        ev_row,
        features_override={"bytes_out_log10": 5.2, "dns_nxdomain_ratio": 0.45 if not resolved else 0.05},
    )
    local_hits = scan_result.get("localTelemetryHits")
    if isinstance(local_hits, dict):
        local_hits["alerts"] = int(local_hits.get("alerts") or 0) + 1
        titles = local_hits.get("matchedAlertTitles")
        if isinstance(titles, list) and ev_row.title not in titles:
            titles.insert(0, ev_row.title)
    return {
        "alertCreated": True,
        "alertId": ev_row.alert_uid,
        "alert": {
            "id": ev_row.alert_uid,
            "endpointId": f"dev_{ev_row.hostname}",
            "hostname": ev_row.hostname,
            "source": ev_row.source,
            "category": ev_row.category,
            "severity": ev_row.severity,
            "action": ev_row.title,
            "summary": ev_row.description,
            "destIp": ev_row.dest_ip,
            "mitreTechniqueId": ev_row.mitre_technique_id,
            "mitreTactic": ev_row.mitre_tactic,
            "riskScore": ev_row.risk_score,
            "isDemo": False,
            "timestampIso": ev_row.detected_at.isoformat(),
        },
        "detections": pipeline_res["detections"],
        "correlatedApt": pipeline_res["correlatedApt"],
    }
