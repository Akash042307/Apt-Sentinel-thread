# APT SENTINEL
**AI-Powered Cybersecurity, Windows/Linux System Monitoring & Threat Investigation Platform**

APT Sentinel preserves the full Deep Pine & Emerald React SOC console while integrating a complete **Python FastAPI** primary backend, **PostgreSQL + Alembic** persistence, **Argon2id + JWT** authentication, a **Windows/Linux `psutil` endpoint agent**, **5 configurable detection rules**, **transparent 0-100 risk scoring**, **Scikit-learn Isolation Forest + Random Forest** ML pipeline, **MITRE ATT&CK** mapping, **multi-stage APT correlation**, **Wazuh / Suricata / Zeek** collectors, **Threat Intelligence** validation/enrichment, **Google Gemini AI**, and a separate **PHP 8.3+ Admin Portal**.

---

## Startup Process

1. **Install Dependencies**:
   ```powershell
   npm install --legacy-peer-deps --no-audit --no-fund
   python -m pip install -r backend/requirements.txt
   ```
2. **Configure `.env`**:
   Copy `.env.example` to `.env` and set secrets (`JWT_SECRET_KEY`, optional `DATABASE_URL` for PostgreSQL, optional `GEMINI_API_KEY`, `OPENCTI_URL`, `OPENCTI_TOKEN`, `VIRUSTOTAL_API_KEY`, `WAZUH_*`, `SURICATA_EVE_LOG_PATH`, `ZEEK_LOG_DIR`).
3. **Initialize Database**:
   ```powershell
   python -m alembic -c backend/alembic.ini upgrade head
   ```
4. **Start Backend & Frontend**:
   ```powershell
   # Terminal 1: FastAPI backend (port 8000)
   npm run dev:backend

   # Terminal 2: React Vite frontend (port 5173)
   npm run dev:frontend
   ```
5. **Start Windows Endpoint Agent** (after registering an endpoint in UI or `POST /api/endpoints/register`):
   ```powershell
   python backend/agent/windows_monitor_agent.py --server http://127.0.0.1:8000 --endpoint-id <ENDPOINT_ID> --token <AGENT_TOKEN>
   ```

---

## API Documentation

Interactive OpenAPI / Swagger UI is served at `http://localhost:8000/docs`.

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/health` | `GET` | Truthful health of backend, database, WebSocket, endpoint agent, Suricata, Zeek, OpenCTI, Wazuh |
| `/api/auth/register`, `/api/auth/login`, `/api/auth/me` | `POST`/`GET` | Argon2id registration, JWT login, current operator profile |
| `/api/endpoints/register`, `/api/endpoints/heartbeat`, `/api/endpoints`, `/api/endpoints/{id}` | `POST`/`GET` | Endpoint registration, heartbeat ingestion, offline timeout status, metrics & counts |
| `/api/telemetry/events` | `POST` | Authenticated endpoint agent telemetry batch -> DB -> Rules + ML + Risk + MITRE + Alert + WS |
| `/api/events/test` | `POST` | Generates a labeled `TEST` security event through the full live pipeline |
| `/api/events` | `GET` | Stored normalized `SecurityEvent` records |
| `/api/detections` | `GET` | Stored rule, ML, and correlation `Detection` records |
| `/api/alerts`, `/api/alerts/{id}`, `/api/alerts/{id}/status` | `GET`/`PATCH` | Alert querying & triage status updates |
| `/api/incidents`, `/api/incidents/{id}` | `GET`/`POST`/`PATCH` | Persistent incident response cases (`OPEN`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE`) |
| `/api/mitre` | `GET` | MITRE ATT&CK matrix with real telemetry hit counts |
| `/api/threat-intelligence/lookup` | `POST` | Strict validation (URL, domain, IPv4/IPv6, SHA256/SHA1/MD5, phone) & optional OpenCTI/VirusTotal/local feed lookup |
| `/api/network`, `/api/suricata/*`, `/api/zeek/*`, `/api/wazuh/*` | `GET`/`POST` | Network flows, Suricata EVE JSON, Zeek JSON/TSV, Wazuh Manager API |
| `/api/reports`, `/api/reports/generate` | `GET`/`POST` | Reports generated from real stored database records |
| `/api/public-ip/detect`, `/api/public-ip/consent`, `/api/public-ip/history` | `GET`/`POST`/`DELETE` | Secure HTTP visitor IP detection (trusted proxy validated), explicit consent gate, PostgreSQL history, anomaly correlation |
| `/api/devices/monitor/summary`, `/api/devices/{id}/rotate-token`, `/api/devices/{id}/events` | `GET`/`POST` | Authorized device status, hashed enrollment token rotation, device security event drilldown |
| `/api/alerts/{id}/acknowledge` | `POST` | Alert acknowledgement with operator attribution, timestamp, audit log, and WebSocket broadcast |
| `/api/network/universal/overview`, `/api/network/universal/history`, `/api/network/universal/sync`, `/api/network/universal/tap-ingest` | `GET`/`POST` | Universal Wi-Fi/Ethernet/Hotspot detection, UTC traffic history, GeoIP map arcs, bandwidth analytics, and optional TAP/mirror-port ingestion |
| `/ws/monitoring` | `WS` | Real-time monitoring & threat alert stream with JWT auth, `ping`/`pong` heartbeat, and HIGH/CRITICAL siren triggers |

### Reverse Proxy & HTTPS Security Notes
- Configure `TRUSTED_PROXY_IPS` in `.env` (e.g. `127.0.0.1,::1,10.0.0.0/8`) ONLY for verified reverse proxies (Nginx/Caddy/ALB) terminating TLS/HTTPS; untrusted `X-Forwarded-For` / `X-Real-IP` headers are ignored automatically.
- Set `WAZUH_API_URL`, `WAZUH_API_USER`, and `WAZUH_API_PASSWORD` strictly in backend `.env` (never in `VITE_*` frontend variables).

---

## Verification Tests

```powershell
python -m pytest backend/tests/test_api.py backend/tests/test_soc_pipeline.py backend/tests/test_apd_modules.py backend/tests/test_network_intel.py backend/tests/test_usb_permission_security.py -v
npm run lint
npx vite build
```

---

## USB Malware Detection & Permission-Based Endpoint Agent Setup

1. **Permission-Based Windows Endpoint Agent** ([permission_endpoint_agent.py](file:///c:/Users/Akash/OneDrive/Desktop/APT-Sentinel/backend/agent/permission_endpoint_agent.py)):
   ```powershell
   # Register & run interactive native Windows permission popup agent (starts only when explicitly launched)
   python backend/agent/permission_endpoint_agent.py --server http://127.0.0.1:8000 --register --api-token "<YOUR_JWT_TOKEN>"
   ```
   - Never grants access from an IP address alone.
   - Displays a native `tkinter` **Allow / Deny** dialog listing the requesting device, administrator, scan scope, and expiration.
   - Runs recursive Microsoft Defender CLI (`MpCmdRun.exe`) or ClamAV scans strictly on approved directories and stops immediately if permission is revoked or expires.

2. **Safe End-to-End Testing with the EICAR Standard Antivirus Test File**:
   - **Never** use real malware for testing. Use a dedicated, isolated test USB drive or isolated lab folder and write the standard harmless 68-byte **EICAR** test string (ONLY inside an isolated test VM/folder with Windows Defender verification enabled):
     `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
   - Connect the USB drive -> confirm `USB_DEVICE_DETECTED` arrives on `/ws/security-events` -> click **Scan USB** -> observe Microsoft Defender CLI report `Virus:DOS/EICAR_Test_File` and trigger the red Critical Alert + optional siren!

3. **USB & Permission API Routes**:
   - `GET /api/devices/usb`, `GET /api/scans`, `POST /api/scans/usb`, `POST /api/scans/{id}/cancel`, `POST /api/scans/usb/{id}/quarantine`, `GET /api/scans/{id}/report`
   - `POST /api/endpoints/request-permission`, `POST /api/endpoints/permission-response`, `GET /api/endpoints/permission-requests`, `POST /api/endpoints/permission-requests/{id}/revoke`, `POST /api/scans/endpoint`
   - `GET /api/endpoints/agent/pending-requests`, `POST /api/endpoints/scan-progress`
   - `WS /ws/security-events`

---

## Windows 11 Installation: Wireshark TShark, Npcap & Nmap

To enable live packet capture, Wireshark protocol dissection, and authorized Nmap subnet discovery on Windows 11:

1. **Python 3.11+ & Node.js 20+** (already configured via `requirements.txt` and `package.json`).
2. **Install Wireshark & TShark**:
   ```powershell
   winget install WiresharkFoundation.Wireshark
   ```
   Or download from `https://www.wireshark.org/download.html`. Default path: `C:\Program Files\Wireshark\tshark.exe`.
3. **Install Npcap** (bundled in the Wireshark Windows installer or downloadable from `https://npcap.com/`):
   - Enable **Install Npcap in WinPcap API-compatible Mode**.
   - Leave *Restrict Npcap driver's access to Administrators only* **unchecked** if you want non-elevated Windows accounts to run TShark captures cleanly (otherwise run the backend terminal as Administrator).
4. **Install Nmap** (for authorized `nmap -sn` host discovery):
   ```powershell
   winget install Insecure.Nmap
   ```
   Default path: `C:\Program Files (x86)\Nmap\nmap.exe`.
5. **Verify Installation**:
   ```powershell
   tshark --version
   tshark -D
   nmap --version
   ```
6. **Optional GeoIP2 Databases**:
   Set `GEOIP_CITY_DB_PATH` and `GEOIP_ASN_DB_PATH` in `.env` (or `ALLOW_PUBLIC_GEOIP_API=true` for approximate public IP registry lookups). Private, loopback, and link-local IP addresses are never sent to external GeoIP providers.

---

## Network Intelligence API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/network/health`, `/api/network/status` | `GET` | TShark, Npcap, Nmap readiness, capture status, authorized subnets |
| `/api/network/interfaces` | `GET` | Wi-Fi, Ethernet, Loopback & TShark `-D` adapter inventory |
| `/api/network/capture/start`, `/api/network/capture/stop`, `/api/network/capture/status`, `/api/network/capture/clear` | `POST`/`GET` | Live async TShark capture lifecycle (consent required) |
| `/api/network/capture/packets`, `/api/network/capture/packets/{frame}`, `/api/network/capture/export` | `GET` | Paginated packet stream, decoded Wireshark protocol tree, CSV/JSON metadata export |
| `/api/network/filter` | `POST` | Safe Wireshark display filter validation (`ip`, `tcp`, `dns`, `ip.addr == ...`, etc.) |
| `/api/network/pcap/upload` | `POST` | Size/magic-validated `.pcap`/`.pcapng` dissection via TShark |
| `/api/network/ip-intelligence/{ip}` | `GET` | `ipaddress` 9-class classification, LAN/WAN, private isolation, approximate GeoIP |
| `/api/network/devices`, `/api/network/devices/refresh-arp` | `GET`/`POST` | ARP + live packet + Nmap local device discovery with OUI vendor mapping |
| `/api/network/discovery/start`, `/api/network/discovery/results` | `POST`/`GET` | Authorized `nmap -sn` host discovery with allowlist & CIDR guards |
| `/api/network/statistics`, `/api/network/alerts`, `/api/network/settings`, `/api/network/settings/cleanup` | `GET`/`POST`/`PATCH` | Protocol breakdown, Chart.js time-series, evidence-based alerts, retention cleanup |
| `/ws/network/packets` | `WS` | Authenticated real-time packet batches, pause/resume & alert channel |
