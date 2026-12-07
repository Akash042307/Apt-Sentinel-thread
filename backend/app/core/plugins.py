"""Extensible Plugin & Adapter Architecture for APT Sentinel."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass
class SocPluginDescriptor:
    plugin_id: str
    name: str
    version: str
    category: str  # telemetry | detection | response | threat_intel | storage
    description: str
    enabled: bool = True
    capabilities: List[str] = field(default_factory=list)


class PluginRegistry:
    """Runtime registry for modular telemetry, detection, SIEM, and defense plugins."""

    def __init__(self) -> None:
        self._plugins: Dict[str, SocPluginDescriptor] = {}
        self._register_builtin_plugins()

    def _register_builtin_plugins(self) -> None:
        builtins = [
            SocPluginDescriptor(
                plugin_id="core.isolation_forest",
                name="Scikit-Learn Isolation Forest & Random Forest",
                version="2.0.0",
                category="detection",
                description="Hybrid unsupervised anomaly + multi-class classification with feature attribution.",
                capabilities=["anomaly_scoring", "feature_attribution", "model_versioning"],
            ),
            SocPluginDescriptor(
                plugin_id="adapter.wazuh",
                name="Wazuh Manager & File Collector",
                version="1.2.0",
                category="telemetry",
                description="Ingests Wazuh Manager API alerts, agent inventory, and alerts.json.",
                capabilities=["auth_bruteforce", "sysmon", "agent_inventory"],
            ),
            SocPluginDescriptor(
                plugin_id="adapter.suricata_zeek",
                name="Suricata EVE JSON & Zeek Log Adapter",
                version="1.2.0",
                category="telemetry",
                description="Parses Suricata IDS EVE JSON and Zeek dns/http/ssl/conn logs.",
                capabilities=["ids_alerts", "dns_anomaly", "domain_risk"],
            ),
            SocPluginDescriptor(
                plugin_id="adapter.wireshark_nmap",
                name="Wireshark TShark & Nmap Host Discovery",
                version="2.0.0",
                category="telemetry",
                description="Real packet dissection, PCAP analyzer, and allowlisted Nmap -sn discovery.",
                capabilities=["pcap_dissection", "live_capture", "ip_intelligence"],
            ),
            SocPluginDescriptor(
                plugin_id="adapter.elasticsearch",
                name="Elasticsearch Security Log Store & Search",
                version="1.0.0",
                category="storage",
                description="Configurable Elasticsearch SIEM indexing and KQL/query_string log search.",
                capabilities=["log_indexing", "siem_search"],
            ),
            SocPluginDescriptor(
                plugin_id="adapter.defender_usb",
                name="Windows USB Guard & Defender/ClamAV Scanner",
                version="1.0.0",
                category="response",
                description="USB hotplug watcher, recursive AV CLI scan, and IP-permission endpoint guard.",
                capabilities=["usb_hotplug", "av_quarantine", "permission_gate"],
            ),
            SocPluginDescriptor(
                plugin_id="defense.playbooks",
                name="Automated Defense Playbooks & Rollback Engine",
                version="1.0.0",
                category="response",
                description="Approval-gated firewall blocking, host isolation, session revocation & rollback.",
                capabilities=["playbook_matching", "rollback", "account_protection"],
            ),
        ]
        for p in builtins:
            self._plugins[p.plugin_id] = p

    def register(self, descriptor: SocPluginDescriptor) -> None:
        self._plugins[descriptor.plugin_id] = descriptor

    def list_plugins(self) -> List[Dict[str, Any]]:
        return [asdict(p) for p in self._plugins.values()]

    def toggle(self, plugin_id: str, enabled: bool) -> Dict[str, Any]:
        if plugin_id not in self._plugins:
            raise KeyError(f"Plugin '{plugin_id}' not found.")
        self._plugins[plugin_id].enabled = enabled
        return asdict(self._plugins[plugin_id])


plugin_registry = PluginRegistry()
