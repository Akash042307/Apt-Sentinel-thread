#!/usr/bin/env bash
# APT Sentinel — Dedicated Linux Network Monitoring Gateway Setup Script
# Supports Ubuntu 22.04/24.04 & Debian 12 with Ethernet, Wi-Fi AP/Bridge, or Android/iPhone USB Tethering WAN.
set -euo pipefail

LAN_IFACE="${LAN_IFACE:-eth0}"
WAN_IFACE="${WAN_IFACE:-usb0}"
LAN_SUBNET="${LAN_SUBNET:-192.168.88.0/24}"
GATEWAY_IP="${GATEWAY_IP:-192.168.88.1}"

echo "[1/5] Installing Zeek, Suricata, TShark, dnsmasq, and Python dependencies..."
sudo apt-get update
sudo apt-get install -y suricata zeek tshark tcpdump dnsmasq iptables-persistent python3-psutil python3-pip

echo "[2/5] Configuring non-root packet capture permissions (dumpcap / tshark)..."
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v dumpcap)" || true
sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v suricata)" || true

echo "[3/5] Enabling Linux IPv4 forwarding and NAT masquerade (${LAN_IFACE} -> ${WAN_IFACE})..."
echo "net.ipv4.ip_forward=1" | sudo tee /etc/sysctl.d/99-apt-sentinel-gateway.conf >/dev/null
sudo sysctl -p /etc/sysctl.d/99-apt-sentinel-gateway.conf

sudo iptables -t nat -C POSTROUTING -s "${LAN_SUBNET}" -o "${WAN_IFACE}" -j MASQUERADE 2>/dev/null \
  || sudo iptables -t nat -A POSTROUTING -s "${LAN_SUBNET}" -o "${WAN_IFACE}" -j MASQUERADE
sudo iptables -C FORWARD -i "${LAN_IFACE}" -o "${WAN_IFACE}" -j ACCEPT 2>/dev/null \
  || sudo iptables -A FORWARD -i "${LAN_IFACE}" -o "${WAN_IFACE}" -j ACCEPT
sudo iptables -C FORWARD -i "${WAN_IFACE}" -o "${LAN_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
  || sudo iptables -A FORWARD -i "${WAN_IFACE}" -o "${LAN_IFACE}" -m state --state RELATED,ESTABLISHED -j ACCEPT

echo "[4/5] Configuring Suricata IDS on ${LAN_IFACE}..."
sudo sed -i "s/interface: eth0/interface: ${LAN_IFACE}/" /etc/suricata/suricata.yaml || true
sudo systemctl enable --now suricata || true

echo "[5/5] Gateway ready. Next, run the APT Sentinel Gateway Sensor Agent:"
echo "  python3 backend/agent/gateway_sensor_agent.py --server https://<SOC_SERVER> --gateway-uid <GATEWAY_UID> --token <GATEWAY_TOKEN> --lan-iface ${LAN_IFACE} --wan-iface ${WAN_IFACE}"
