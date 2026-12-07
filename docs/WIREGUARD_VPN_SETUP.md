# APT Sentinel — Multi-Laptop LAN & WireGuard VPN Architecture Guide

## 1. Network Architecture Overview

APT Sentinel supports connecting secondary Windows 11 endpoints across **two secure connectivity modes** without exposing the backend server directly to the public internet:

1. **Same Wi-Fi / LAN Mode (`LAN`)**
   - Main SOC Windows 11 laptop runs the backend (`0.0.0.0:8000`).
   - Secondary Windows laptops on the same Wi-Fi/LAN connect using the Main SOC Server LAN IP (e.g., `http://<SOC-LAN-IP>:8000`) or behind a local HTTPS proxy.
   - Windows Defender Firewall on the Main SOC laptop allows TCP port `8000` (or `443`) **only** on the `Private` network profile and trusted WireGuard subnet.

2. **Remote Connection Over WireGuard VPN (`VPN`) + HTTPS**
   - Main SOC Server laptop acts as an authorized WireGuard VPN endpoint (e.g., VPN interface IP `10.8.0.1/24`), or sits inside a WireGuard mesh peer topology (hub peer on VPS/router if behind double-NAT/CGNAT).
   - Remote Windows laptops install [WireGuard for Windows](https://www.wireguard.com/install/) with their own locally generated private/public keypair (`AllowedIPs = 10.8.0.1/32`).
   - All agent-to-backend traffic over VPN flows inside the encrypted WireGuard tunnel AND terminates TLS (`HTTPS`) via Caddy or Nginx bound **strictly** to the WireGuard IP (`10.8.0.1:443 -> 127.0.0.1:8000`).

> **CRITICAL SECURITY RULES**
> - **Never** expose an unencrypted Python development server directly to `0.0.0.0` on the public internet or create unauthenticated router port forwarding to TCP `8000`.
> - **Never** store WireGuard private keys in the frontend, database, or repository. Generate private keys locally on each laptop.
> - **Never** bypass one-time enrollment codes or administrator approval.

---

## 2. WireGuard Key Generation (Run Locally on Each Machine)

On Windows PowerShell (with WireGuard installed in `C:\Program Files\WireGuard`):

```powershell
# Generate Private & Public Keys locally (DO NOT commit privatekey to git or UI)
$priv = & "C:\Program Files\WireGuard\wg.exe" genkey
$pub  = $priv | & "C:\Program Files\WireGuard\wg.exe" pubkey
Write-Host "Public Key (share with SOC Admin peer config): $pub"
```

---

## 3. Sample WireGuard Configuration Templates

### A. Main SOC Laptop (`wg0-soc-server.conf` — keep private key local only)

```ini
[Interface]
PrivateKey = <MAIN_SOC_PRIVATE_KEY_GENERATED_LOCALLY>
Address = 10.8.0.1/24
ListenPort = 51820

# Authorized Remote Laptop #1
[Peer]
PublicKey = <REMOTE_LAPTOP_1_PUBLIC_KEY>
AllowedIPs = 10.8.0.11/32
```

### B. Remote Windows Laptop (`wg0-endpoint.conf` — keep private key local only)

```ini
[Interface]
PrivateKey = <REMOTE_LAPTOP_PRIVATE_KEY_GENERATED_LOCALLY>
Address = 10.8.0.11/24
DNS = 1.1.1.1

[Peer]
PublicKey = <MAIN_SOC_PUBLIC_KEY>
Endpoint = <SOC_VPN_HUB_PUBLIC_HOST>:51820
AllowedIPs = 10.8.0.1/32
PersistentKeepalive = 25
```

> Note: If the Main SOC laptop is behind a residential ISP NAT/CGNAT without a static public IP, place a lightweight WireGuard relay hub (VPS with static public IP) listening on UDP `51820`, and connect both the Main SOC laptop (`10.8.0.2`) and remote laptops (`10.8.0.11+`) to that relay hub (`AllowedIPs = 10.8.0.0/24`).

---

## 4. HTTPS Reverse Proxy on Main SOC Server (Caddy Example)

Install Caddy on the Main SOC Windows Server and bind HTTPS strictly to the WireGuard IP (`10.8.0.1`) and LAN interface—never exposing unauthenticated plain HTTP over WAN:

```caddyfile
10.8.0.1 {
    tls internal
    reverse_proxy 127.0.0.1:8000
}
```

Then export Caddy's internal root CA cert (`root.crt`) once to authorized remote laptops and pass `--ca-cert C:\APT-Sentinel\root.crt` to `windows_endpoint_agent.py`.

---

## 5. Step-by-Step Multi-Laptop Onboarding

1. **Main SOC Server**:
   - Start backend + frontend: `uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000` (or behind Caddy HTTPS).
   - Sign in as Administrator -> open **USB & Permission** (or **Endpoints**) -> click **Generate Enrollment Code**.
2. **Secondary Laptop (Same Wi-Fi/LAN)**:
   ```powershell
   python backend/agent/windows_endpoint_agent.py `
     --server http://<SOC_LAN_IP>:8000 `
     --enroll-code ORG-XXXXXX-XXXX
   ```
3. **Remote Laptop (WireGuard VPN + HTTPS)**:
   ```powershell
   python backend/agent/windows_endpoint_agent.py `
     --server https://10.8.0.1 `
     --ca-cert C:\APT-Sentinel\root.crt `
     --mode VPN `
     --enroll-code ORG-XXXXXX-XXXX
   ```
4. **Admin Approval**:
   - The Main SOC Dashboard displays a real-time **Pending Registration** alert with Hostname, LAN/VPN IP, and Registration Time.
   - Click **Approve** to issue a device-specific `X-Agent-Token` (stored SHA-256 hashed on the server), or **Reject** to deny enrollment.
   - Click **Revoke** at any time to immediately block an endpoint's heartbeats.
5. **Safe Uninstall (on Endpoint Laptop)**:
   ```powershell
   python backend/agent/windows_endpoint_agent.py --uninstall
   ```
