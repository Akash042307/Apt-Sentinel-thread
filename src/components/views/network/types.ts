export interface ToolCheckStatus {
  installed: boolean;
  path?: string | null;
  version?: string | null;
  error?: string | null;
}

export interface NpcapCheckStatus {
  installed: boolean;
  required: boolean;
  driverPresent: boolean;
  serviceState: string;
  message: string;
}

export interface NetworkInterfaceItem {
  interfaceId: string;
  name: string;
  description: string;
  adapterType: string;
  status: string;
  ipv4Address?: string | null;
  ipv6Address?: string | null;
  macAddress?: string | null;
  gateway?: string | null;
  subnetMask?: string | null;
  networkPrefix?: string | null;
  tsharkIndex?: string | null;
  captureAvailable: boolean;
  captureError?: string | null;
}

export interface CaptureStatusSnapshot {
  running: boolean;
  paused: boolean;
  sessionUid?: string | null;
  interfaceId?: string | null;
  interfaceName?: string | null;
  captureFilter: string;
  displayFilter: string;
  totalPackets: number;
  incomingPackets: number;
  outgoingPackets: number;
  totalBytes: number;
  averagePacketSize: number;
  packetsPerSecond: number;
  bytesPerSecond: number;
  durationSeconds: number;
  droppedPackets: number;
  errorCount: number;
  lastError?: string | null;
  bufferedPackets: number;
  maxBufferedPackets?: number | null;
  payloadCaptureEnabled: boolean;
}

export interface CapturedPacketItem {
  frameNumber: number;
  timeEpoch: number;
  frameTime: string;
  length: number;
  protocols: string;
  protocol: string;
  srcMac?: string | null;
  dstMac?: string | null;
  srcIp?: string | null;
  dstIp?: string | null;
  ipVersion?: number | null;
  srcPort?: number | null;
  dstPort?: number | null;
  transportProtocol?: string | null;
  tcpFlags?: string | null;
  dnsQuery?: string | null;
  dnsIsResponse?: boolean | null;
  direction: string;
  trafficScope: string;
  flowType?: string;
  srcClassification?: string | null;
  dstClassification?: string | null;
  info: string;
}

export interface PacketDetailsTree {
  frameNumber: number;
  layers: Array<{ name: string; fields: Record<string, unknown> }>;
  payloadIncluded: boolean;
  hexDump?: string | null;
  bytesNote?: string | null;
}

export interface IpIntelligenceData {
  ipAddress: string;
  ipVersion: number;
  classification: string;
  isPrivate: boolean;
  isPublic: boolean;
  isLoopback: boolean;
  isLinkLocal: boolean;
  isMulticast: boolean;
  isReserved: boolean;
  isUnspecified: boolean;
  scopeLabel: string;
  geoStatus: string;
  approximateGeolocation?: {
    country?: string | null;
    region?: string | null;
    city?: string | null;
    latitude?: number | null;
    longitude?: number | null;
    isp?: string | null;
    asn?: string | null;
    organization?: string | null;
    isApproximate: boolean;
  } | null;
  reputation: string;
  abuseScore?: number | null;
  iocContext?: string | null;
  disclaimer: string;
  lastCheckedAt?: string | null;
}

export interface DiscoveredDeviceItem {
  id: number;
  ipAddress: string;
  macAddress?: string | null;
  hostname?: string | null;
  vendor?: string | null;
  interfaceName?: string | null;
  networkClassification: string;
  deviceState: 'currently_observed' | 'previously_observed' | 'discovered' | 'unverified' | string;
  discoverySource: string;
  packetCount: number;
  bytesTransferred: number;
  firstSeen?: string | null;
  lastSeen?: string | null;
}

export interface ProtocolStatItem {
  protocol: string;
  packetCount: number;
  percentage: number;
  bytesTransferred: number;
  latestActivity?: string | null;
}

export interface NetworkStatisticsData extends CaptureStatusSnapshot {
  protocols: ProtocolStatItem[];
  topSourceIps: Array<{ ip: string; count: number }>;
  topDestIps: Array<{ ip: string; count: number }>;
  topDestPorts: Array<{ port: string; count: number }>;
  timeline: Array<{ timestamp: string; packets: number; bytes: number }>;
}

export interface NmapScanRecord {
  scanUid: string;
  targetCidr: string;
  command: string;
  toolVersion?: string | null;
  status: string;
  hostsDiscovered: number;
  hosts: Array<{
    ipAddress: string;
    macAddress?: string | null;
    vendor?: string | null;
    hostname?: string | null;
    status: string;
    classification: string;
  }>;
  errorMessage?: string | null;
  startedBy: string;
  startedAt?: string | null;
  completedAt?: string | null;
}

export interface NetworkAlertItem {
  alertId: string;
  sessionUid?: string | null;
  timestamp?: string | null;
  sourceIp?: string | null;
  destIp?: string | null;
  protocol: string;
  detectionRule: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  evidence: string;
  riskScore: number;
  investigationStatus: string;
}

export interface PcapAnalysisResult {
  sessionUid: string;
  filename: string;
  displayFilter: string;
  totalPackets: number;
  totalBytes: number;
  averagePacketSize: number;
  packets: CapturedPacketItem[];
  protocols: ProtocolStatItem[];
  topSourceIps: Array<{ ip: string; count: number }>;
  topDestIps: Array<{ ip: string; count: number }>;
  topDestPorts: Array<{ port: string; count: number }>;
  alertsTriggered: NetworkAlertItem[];
}
