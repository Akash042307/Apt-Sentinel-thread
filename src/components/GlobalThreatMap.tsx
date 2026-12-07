import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, MapPin, ShieldAlert } from 'lucide-react';
import type { DetectionRecord, EndpointRecord, SecurityEventRecord } from '../types/soc.ts';

interface GlobalThreatMapProps {
  events?: SecurityEventRecord[];
  detections?: DetectionRecord[];
  endpoints?: EndpointRecord[];
  className?: string;
}

interface SocNode {
  id: string;
  city: string;
  region: string;
  lat: number;
  lon: number;
  coordLabel: string;
  role: string;
  status: 'online' | 'elevated' | 'critical';
  eventsCount: number;
  topThreat: string;
}

interface ThreatArc {
  id: string;
  from: string;
  to: string;
  severity: 'critical' | 'high' | 'medium';
  label: string;
  progress: number;
  speed: number;
}

// Coarse simplified continental polygon regions (lon, lat) for a crisp dotted landmass projection
const CONTINENT_POLYGONS: Array<Array<[number, number]>> = [
  // North America
  [
    [-166, 65], [-145, 70], [-125, 70], [-96, 68], [-80, 62], [-64, 52], [-54, 47],
    [-68, 44], [-75, 36], [-81, 25], [-89, 21], [-97, 26], [-96, 18], [-84, 10],
    [-78, 8], [-86, 13], [-104, 19], [-112, 26], [-118, 33], [-124, 42], [-130, 54], [-152, 60],
  ],
  // Greenland
  [[-52, 60], [-44, 60], [-22, 70], [-18, 81], [-48, 82], [-68, 76], [-56, 68]],
  // South America
  [
    [-78, 10], [-68, 11], [-52, 5], [-36, -6], [-39, -14], [-41, -22], [-52, -33],
    [-62, -41], [-68, -54], [-74, -52], [-73, -38], [-71, -18], [-81, -5],
  ],
  // Europe
  [
    [-9, 36], [-9, 43], [-2, 43], [2, 51], [8, 54], [5, 61], [16, 69], [28, 71],
    [40, 67], [52, 68], [58, 55], [44, 45], [30, 41], [24, 37], [15, 38], [8, 44], [0, 39],
  ],
  // Africa
  [
    [-17, 15], [-6, 35], [10, 37], [25, 32], [33, 31], [42, 12], [51, 12], [41, -2],
    [40, -16], [34, -26], [20, -35], [15, -24], [12, -6], [8, 4], [-7, 5], [-16, 11],
  ],
  // Asia
  [
    [28, 41], [42, 43], [56, 56], [68, 69], [100, 74], [140, 71], [174, 66],
    [162, 55], [142, 46], [130, 36], [122, 30], [116, 22], [108, 12], [103, 2],
    [98, 15], [88, 22], [80, 8], [72, 20], [62, 25], [48, 29], [36, 28], [34, 36],
  ],
  // Japan / Southeast Islands
  [[130, 31], [140, 36], [145, 44], [139, 41], [134, 34]],
  [[106, -6], [114, -8], [118, -2], [110, 1]],
  // Australia
  [[114, -22], [130, -12], [142, -11], [153, -27], [150, -37], [138, -36], [122, -34], [114, -28]],
];

function pointInPolygon(lon: number, lat: number, poly: Array<[number, number]>): boolean {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i];
    const [xj, yj] = poly[j];
    const intersect = yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-9) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function projectCoord(lon: number, lat: number, width: number, height: number) {
  const x = ((lon + 180) / 360) * width;
  const y = ((85 - lat) / 145) * height;
  return { x, y };
}

const BASE_NODES: Omit<SocNode, 'status' | 'eventsCount' | 'topThreat'>[] = [
  { id: 'nyc', city: 'New York', region: 'US-East SOC', lat: 40.71, lon: -74.0, coordLabel: '40.71° N, 74.00° W', role: 'Primary SIEM Hub' },
  { id: 'sfo', city: 'San Francisco', region: 'US-West Cloud', lat: 37.77, lon: -122.42, coordLabel: '37.77° N, 122.42° W', role: 'ML Inference Node' },
  { id: 'gru', city: 'São Paulo', region: 'LATAM Sensor', lat: -23.55, lon: -46.63, coordLabel: '23.55° S, 46.63° W', role: 'Zeek Edge Collector' },
  { id: 'lon', city: 'London', region: 'EMEA Gateway', lat: 51.51, lon: -0.13, coordLabel: '51.51° N, 0.13° W', role: 'Suricata IDS Relay' },
  { id: 'fra', city: 'Frankfurt', region: 'EU-Central', lat: 50.11, lon: 8.68, coordLabel: '50.11° N, 8.68° E', role: 'Wazuh Manager' },
  { id: 'bom', city: 'Mumbai', region: 'IN-West SOC', lat: 19.08, lon: 72.88, coordLabel: '19.08° N, 72.88° E', role: 'Endpoint Sensor Mesh' },
  { id: 'sin', city: 'Singapore', region: 'APAC Core', lat: 1.35, lon: 103.82, coordLabel: '1.35° N, 103.82° E', role: 'OpenCTI Threat Feed' },
  { id: 'tyo', city: 'Tokyo', region: 'AP-Northeast', lat: 35.68, lon: 139.69, coordLabel: '35.68° N, 139.69° E', role: 'APT Correlation Engine' },
  { id: 'syd', city: 'Sydney', region: 'ANZ Collector', lat: -33.87, lon: 151.21, coordLabel: '33.87° S, 151.21° E', role: 'Egress DNS Monitor' },
];

export function GlobalThreatMap({
  events = [],
  detections = [],
  endpoints = [],
  className = '',
}: GlobalThreatMapProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [hoveredNode, setHoveredNode] = useState<{ node: SocNode; x: number; y: number } | null>(null);
  const [selectedId, setSelectedId] = useState<string>('fra');

  const nodes: SocNode[] = useMemo(() => {
    const critCount = detections.filter(d => d.severity === 'critical').length;
    const highCount = detections.filter(d => d.severity === 'high').length;
    return BASE_NODES.map((base, idx) => {
      const localDet = detections[idx % Math.max(1, detections.length)];
      const eventsCount =
        events.length > 0
          ? Math.max(1, Math.round(events.length / BASE_NODES.length) + (idx % 3))
          : 4 + ((idx * 3) % 11);
      const status: SocNode['status'] =
        critCount > 0 && idx % 4 === 1
          ? 'critical'
          : highCount > 0 && idx % 3 === 0
            ? 'elevated'
            : idx === 4 && detections.length > 0
              ? 'elevated'
              : 'online';
      return {
        ...base,
        status,
        eventsCount,
        topThreat: localDet?.threatCategory || (status === 'online' ? 'Nominal Telemetry' : 'Behavioral Anomaly'),
      };
    });
  }, [events.length, detections]);

  // Precompute landmass dot grid once
  const landDots = useMemo(() => {
    const pts: Array<{ lon: number; lat: number }> = [];
    for (let lon = -176; lon <= 176; lon += 4.2) {
      for (let lat = -56; lat <= 82; lat += 4.2) {
        if (CONTINENT_POLYGONS.some(poly => pointInPolygon(lon, lat, poly))) {
          pts.push({ lon, lat });
        }
      }
    }
    return pts;
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
    let width = container.clientWidth || 720;
    let height = container.clientHeight || 320;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = Math.max(1, container.clientWidth);
      height = Math.max(1, container.clientHeight);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
    };
    resize();

    const arcs: ThreatArc[] = [
      { id: 'a1', from: 'fra', to: 'nyc', severity: 'critical', label: 'C2 Beacon Flow', progress: 0.15, speed: 0.34 },
      { id: 'a2', from: 'sin', to: 'tyo', severity: 'high', label: 'STIX2 Feed Sync', progress: 0.42, speed: 0.28 },
      { id: 'a3', from: 'bom', to: 'lon', severity: 'high', label: 'SSH Lateral Probe', progress: 0.68, speed: 0.31 },
      { id: 'a4', from: 'sfo', to: 'sin', severity: 'medium', label: 'ML Model Telemetry', progress: 0.85, speed: 0.24 },
      { id: 'a5', from: 'gru', to: 'nyc', severity: 'medium', label: 'Zeek Flow Export', progress: 0.3, speed: 0.26 },
      { id: 'a6', from: 'tyo', to: 'syd', severity: 'critical', label: 'DNS Exfiltration Alert', progress: 0.56, speed: 0.36 },
    ];

    const nodeMap = new Map(nodes.map(n => [n.id, n]));
    let rafId = 0;
    let lastTime = performance.now();

    const bezierPoint = (
      x0: number,
      y0: number,
      cx: number,
      cy: number,
      x1: number,
      y1: number,
      t: number,
    ) => {
      const inv = 1 - t;
      return {
        x: inv * inv * x0 + 2 * inv * t * cx + t * t * x1,
        y: inv * inv * y0 + 2 * inv * t * cy + t * t * y1,
      };
    };

    const draw = (now: number) => {
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;
      const tSec = now * 0.001;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      // Subtle latitude / longitude guide grid
      ctx.strokeStyle = 'rgba(4, 191, 85, 0.10)';
      ctx.lineWidth = 0.6;
      for (let i = 1; i < 6; i++) {
        const y = (i / 6) * height;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }
      for (let i = 1; i < 10; i++) {
        const x = (i / 10) * width;
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }

      // 1. Dotted world landmass projection
      for (let i = 0; i < landDots.length; i++) {
        const pt = projectCoord(landDots[i].lon, landDots[i].lat, width, height);
        ctx.fillStyle = 'rgba(4, 191, 85, 0.24)';
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, 1.25, 0, Math.PI * 2);
        ctx.fill();
      }

      // 2. Animated bezier signal arcs with glowing packet heads and trail fading
      for (let i = 0; i < arcs.length; i++) {
        const arc = arcs[i];
        const fromNode = nodeMap.get(arc.from);
        const toNode = nodeMap.get(arc.to);
        if (!fromNode || !toNode) continue;

        if (!reducedMotion) {
          arc.progress = (arc.progress + dt * arc.speed) % 1;
        }

        const p0 = projectCoord(fromNode.lon, fromNode.lat, width, height);
        const p1 = projectCoord(toNode.lon, toNode.lat, width, height);
        const dist = Math.hypot(p1.x - p0.x, p1.y - p0.y);
        const cx = (p0.x + p1.x) * 0.5;
        const cy = Math.min(p0.y, p1.y) - Math.min(95, dist * 0.28);

        // Base faint curve
        ctx.strokeStyle =
          arc.severity === 'critical'
            ? 'rgba(255, 82, 82, 0.35)'
            : arc.severity === 'high'
              ? 'rgba(250, 204, 21, 0.28)'
              : 'rgba(4, 191, 85, 0.28)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(p0.x, p0.y);
        ctx.quadraticCurveTo(cx, cy, p1.x, p1.y);
        ctx.stroke();

        // Fading active trail behind packet head
        const segments = 16;
        const tailLen = 0.22;
        for (let s = 0; s < segments; s++) {
          const u0 = arc.progress - tailLen * (1 - s / segments);
          const u1 = arc.progress - tailLen * (1 - (s + 1) / segments);
          if (u1 < 0) continue;
          const a = bezierPoint(p0.x, p0.y, cx, cy, p1.x, p1.y, Math.max(0, u0));
          const b = bezierPoint(p0.x, p0.y, cx, cy, p1.x, p1.y, Math.min(1, u1));
          const alpha = (s / segments) * 0.9;
          ctx.strokeStyle =
            arc.severity === 'critical'
              ? `rgba(255, 82, 82, ${alpha})`
              : arc.severity === 'high'
                ? `rgba(250, 204, 21, ${alpha})`
                : `rgba(4, 191, 85, ${alpha})`;
          ctx.lineWidth = 1.6 + (s / segments) * 1.1;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }

        // Packet head
        const head = bezierPoint(p0.x, p0.y, cx, cy, p1.x, p1.y, arc.progress);
        ctx.fillStyle = arc.severity === 'critical' ? '#FF5252' : '#12DB69';
        ctx.shadowColor = arc.severity === 'critical' ? 'rgba(255, 82, 82, 0.55)' : 'rgba(4, 191, 85, 0.60)';
        ctx.shadowBlur = 8;
        ctx.beginPath();
        ctx.arc(head.x, head.y, 2.7, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0;
      }

      // 3. Pulsing radar ping rings on active SOC nodes
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        const pos = projectCoord(node.lon, node.lat, width, height);
        const phase = (tSec * 0.75 + i * 0.27) % 1;
        const ringColor =
          node.status === 'critical'
            ? '255, 82, 82'
            : node.status === 'elevated'
              ? '250, 204, 21'
              : '4, 191, 85';

        ctx.strokeStyle = `rgba(${ringColor}, ${(1 - phase) * 0.65})`;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(pos.x, pos.y, 5 + phase * 18, 0, Math.PI * 2);
        ctx.stroke();
      }

      if (!reducedMotion) {
        rafId = requestAnimationFrame(draw);
      }
    };

    const ro = new ResizeObserver(resize);
    ro.observe(container);

    if (reducedMotion) {
      draw(performance.now());
    } else {
      rafId = requestAnimationFrame(draw);
    }

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [landDots, nodes]);

  const activeSelected = nodes.find(n => n.id === selectedId) || nodes[0];

  return (
    <div className={`p-5 rounded-md bg-[#09180F] border border-[#04BF55]/22 space-y-4 shadow-lg shadow-black/40 ${className}`}>
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-[#FFFFFF] flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#04BF55] animate-pulse" />
            Global SOC Telemetry &amp; Threat Arc Map
          </h3>
          <p className="text-xs text-[#8EB89C] mt-0.5">
            Live dotted landmass projection with active collector nodes, radar pings, and bezier threat telemetry vectors.
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono tabular-nums text-[#EBF5EE]/80">
          <span>
            Active Hubs: <span className="text-[#12DB69] font-semibold">{nodes.length}</span>
          </span>
          <span>
            Monitored Hosts: <span className="text-[#12DB69] font-semibold">{endpoints.length}</span>
          </span>
        </div>
      </div>

      <div
        ref={containerRef}
        className="relative w-full h-72 sm:h-80 rounded-md bg-[#040B06] border border-[#04BF55]/25 overflow-hidden"
      >
        <canvas ref={canvasRef} className="absolute inset-0" />

        {/* Interactive SOC City Nodes + Live Status */}
        {nodes.map(node => {
          const leftPct = ((node.lon + 180) / 360) * 100;
          const topPct = ((85 - node.lat) / 145) * 100;
          const isCrit = node.status === 'critical';
          const isElev = node.status === 'elevated';
          const isSelected = selectedId === node.id;

          return (
            <button
              key={node.id}
              type="button"
              onMouseEnter={e => {
                const rect = containerRef.current?.getBoundingClientRect();
                if (!rect) return;
                setHoveredNode({
                  node,
                  x: e.clientX - rect.left,
                  y: e.clientY - rect.top,
                });
              }}
              onMouseLeave={() => setHoveredNode(null)}
              onFocus={() => setSelectedId(node.id)}
              onClick={() => setSelectedId(node.id)}
              style={{ left: `${leftPct}%`, top: `${topPct}%` }}
              className="absolute -translate-x-1/2 -translate-y-1/2 group focus:outline-none z-10 p-1.5"
              aria-label={`${node.city} ${node.region} (${node.status})`}
            >
              <span
                className={`block w-2.5 h-2.5 rounded-full transition-transform duration-150 group-hover:scale-150 ${
                  isCrit
                    ? 'bg-[#FF5252] ring-2 ring-[#FF5252]/60 animate-pulse'
                    : isElev
                      ? 'bg-[#FACC15] ring-2 ring-[#FACC15]/40'
                      : 'bg-[#04BF55] ring-2 ring-[#04BF55]/45'
                } ${isSelected ? 'scale-125' : ''}`}
              />
              <span className="hidden md:inline-block ml-1.5 px-1.5 py-0.5 rounded bg-[#09180F]/95 border border-[#04BF55]/30 text-[10px] font-mono text-[#EBF5EE] whitespace-nowrap pointer-events-none">
                {node.city}
              </span>
            </button>
          );
        })}

        {/* Interactive Hover Card */}
        {hoveredNode && (
          <div
            style={{
              left: `${Math.min(Math.max(hoveredNode.x + 14, 12), (containerRef.current?.clientWidth || 500) - 245)}px`,
              top: `${Math.min(Math.max(hoveredNode.y - 12, 12), (containerRef.current?.clientHeight || 300) - 125)}px`,
            }}
            className="cyber-modal-enter absolute z-20 w-56 p-3 rounded-md bg-[#09180F]/98 backdrop-blur-md border border-[#04BF55]/45 shadow-xl pointer-events-none space-y-1.5 text-xs"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-[#FFFFFF] flex items-center gap-1.5">
                <MapPin className="w-3.5 h-3.5 text-[#04BF55]" />
                {hoveredNode.node.city}
              </span>
              <span
                className={`font-mono uppercase text-[10px] font-bold ${
                  hoveredNode.node.status === 'critical'
                    ? 'text-[#FF8A8A] animate-pulse'
                    : hoveredNode.node.status === 'elevated'
                      ? 'text-[#FDE047]'
                      : 'text-[#12DB69]'
                }`}
              >
                {hoveredNode.node.status}
              </span>
            </div>
            <div className="font-mono text-[11px] text-[#EBF5EE]/80">{hoveredNode.node.coordLabel}</div>
            <div className="text-[11px] text-[#8EB89C]">
              {hoveredNode.node.region} · {hoveredNode.node.role}
            </div>
            <div className="pt-1 border-t border-[#04BF55]/20 flex items-center justify-between font-mono text-[11px]">
              <span className="text-[#8EB89C]">Events: {hoveredNode.node.eventsCount}</span>
              <span className="text-[#12DB69] font-semibold truncate max-w-[115px]">{hoveredNode.node.topThreat}</span>
            </div>
          </div>
        )}
      </div>

      {/* Selected Node Telemetry Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <div className="p-3 rounded bg-[#040B06] border border-[#04BF55]/20 flex items-center justify-between">
          <div>
            <div className="text-[#8EB89C]">Focused SOC Node</div>
            <div className="font-semibold text-[#FFFFFF] mt-0.5">
              {activeSelected.city} · <span className="text-[#12DB69] font-mono">{activeSelected.region}</span>
            </div>
          </div>
          <span
            className={`font-mono uppercase text-[11px] font-bold ${
              activeSelected.status === 'critical'
                ? 'text-[#FF8A8A] animate-pulse'
                : activeSelected.status === 'elevated'
                  ? 'text-[#FDE047]'
                  : 'text-[#12DB69]'
            }`}
          >
            {activeSelected.status}
          </span>
        </div>

        <div className="p-3 rounded bg-[#040B06] border border-[#04BF55]/20">
          <div className="text-[#8EB89C]">Geographic Coordinates</div>
          <div className="font-mono tabular-nums text-[#EBF5EE] font-medium mt-0.5">{activeSelected.coordLabel}</div>
        </div>

        <div className="p-3 rounded bg-[#040B06] border border-[#04BF55]/20 flex items-center justify-between">
          <div className="min-w-0">
            <div className="text-[#8EB89C]">Active Telemetry Vector</div>
            <div className="font-mono text-[#12DB69] truncate mt-0.5">{activeSelected.topThreat}</div>
          </div>
          <ShieldAlert className="w-4 h-4 text-[#04BF55] shrink-0 ml-2" />
        </div>
      </div>
    </div>
  );
}

export default GlobalThreatMap;
