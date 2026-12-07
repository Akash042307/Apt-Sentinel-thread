# APT Sentinel — Real-World Network-Wide Monitoring Gateway Architecture

## 1. Architecture Diagram

```mermaid
flowchart TB
    subgraph Clients["Authorized Client Devices (Admin Approval Required)"]
        A1["Android Phone"]
        A2["iPhone / iPad"]
        W1["Windows 11 Laptop"]
        L1["Linux Workstation"]
    end

    AP["Wi-Fi Access Point / Managed Switch (Bridge or AP Mode)"]
    Clients --> AP

    subgraph GW["Dedicated Linux Monitoring Gateway (Ubuntu/Debian)"]
        LAN["LAN / Bridge Interface (br0 / eth0)"]
        ZEEK["Zeek (conn.log, dns.log, http.log, ssl.log)"]
        SURI["Suricata IDS (eve.json)"]
        PCAP["dumpcap / TShark (cap_net_raw)"]
        AGENT["gateway_sensor_agent.py"]
        LAN --> ZEEK
        LAN --> SURI
        LAN --> PCAP
        ZEEK --> AGENT
        SURI --> AGENT
    end

    AP --> LAN

    subgraph WAN["Upstream Internet (No Carrier/Phone Bypass)"]
        R1["Jio Fiber / Airtel / TP-Link / D-Link Router"]
        M1["Android / iPhone USB Tethering (usb0 / ipheth) or Hotspot WAN"]
    end

    GW -->|"NAT / IPv4 Forwarding"| WAN

    subgraph SOC["APT Sentinel Backend (HTTPS + WSS)"]
        API["FastAPI (/api/gateway/*)"]
        DB["PostgreSQL (gateway_nodes, authorized_gateway_devices, gateway_traffic_flows)"]
        WS["WebSocket (/ws/monitoring)"]
        UI["APT Sentinel Dashboard (Network Gateway View)"]
        API --> DB
        API --> WS
        WS --> UI
    end

    AGENT -->|"HTTPS POST /api/gateway/telemetry/ingest (X-Gateway-Token)"| API
```

---

## 2. Mobile Hotspot & Consumer Router Configuration

### Why Direct Laptop-to-Hotspot Monitoring Is Limited
When a Windows/Linux laptop connects directly to an Android or iPhone hotspot, client isolation prevents the laptop from seeing traffic sent by other phones on the hotspot. APT Sentinel automatically flags **`PARTIAL VISIBILITY`** or **`NOT CONFIGURED`** in this case rather than fabricating device traffic.

### Supported Solution: Monitoring Gateway Between Clients & Mobile Hotspot
1. **Hardware:** Ubuntu/Debian PC, mini-PC, or Raspberry Pi with two interfaces (e.g., Ethernet/Wi-Fi AP on `br0`/`eth0` for client devices, and USB port or secondary Wi-Fi adapter on `usb0`/`wlan1` for WAN).
2. **Enable Upstream Hotspot WAN:**
   - **Android:** Connect phone via USB → enable **USB Tethering** (shows as `usb0` or `enx...`).
   - **iPhone:** Install `usbmuxd` (`sudo apt-get install -y usbmuxd`), connect via USB, trust the computer, and enable **Personal Hotspot** (`ipheth` interface).
3. **Connect Authorized Client Devices:** Connect your phones, tablets, and laptops to the Access Point or Switch plugged into the Linux gateway's `LAN_IFACE`.
4. **Install & Start Gateway:**
   ```bash
   sudo LAN_IFACE=eth0 WAN_IFACE=usb0 bash deployment/linux_monitoring_gateway_setup.sh
   python3 backend/agent/gateway_sensor_agent.py \
     --server https://<SOC_SERVER>:8000 \
     --gateway-uid <GATEWAY_UID> \
     --token <GATEWAY_TOKEN> \
     --lan-iface eth0 \
     --wan-iface usb0 \
     --wan-type android_usb
   ```

### Consumer Router / Managed Switch Options (Jio Fiber / Airtel / TP-Link / D-Link)
- **Option A (Dedicated Gateway / AP Mode):** Put your TP-Link/D-Link router in **Access Point (AP) Mode** behind the Linux Monitoring Gateway so all Wi-Fi client traffic traverses the gateway cleanly.
- **Option B (Managed Switch SPAN / Port Mirroring):** Mirror the router uplink port to a dedicated capture NIC on the sensor host and ingest via `POST /api/network/universal/tap-ingest` or `gateway_sensor_agent.py`.

---

## 3. Windows & Linux Setup Commands

### Windows (SOC Dashboard / Endpoint Host)
```powershell
winget install WiresharkFoundation.Wireshark
winget install Insecure.Nmap
python -m pip install -r backend/requirements.txt
npm install --legacy-peer-deps --no-audit --no-fund
python -m alembic -c backend/alembic.ini upgrade head
npm run dev:backend
```

### Linux (Monitoring Gateway / Sensor)
```bash
sudo apt-get update
sudo apt-get install -y suricata zeek tshark tcpdump dnsmasq iptables-persistent python3-psutil usbmuxd
sudo bash deployment/linux_monitoring_gateway_setup.sh
```

---

## 4. Gateway API Reference

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/gateway/overview` | `GET` | Module 8 validation state (`ACTIVE`, `PARTIAL VISIBILITY`, `SENSOR OFFLINE`, `NOT CONFIGURED`), 6 checks, devices & flows |
| `/api/gateway/register` | `POST` | Register a gateway node and receive a one-time SHA-256 hashed `gatewayToken` |
| `/api/gateway/devices/discover` | `POST` | Discover LAN devices into `PENDING_APPROVAL` state |
| `/api/gateway/devices` | `GET` | List discovered and authorized devices |
| `/api/gateway/devices/{device_uid}/approve` | `POST` | Administrator `APPROVED` / `REVOKED` decision |
| `/api/gateway/devices/{device_uid}/traffic` | `GET` | Device-wise traffic history & timeline |
| `/api/gateway/traffic/history` | `GET` | Query gateway traffic history by device, protocol, and severity |
| `/api/gateway/telemetry/ingest` | `POST` | Authenticated gateway telemetry ingestion (drops unapproved device flows) |
