import { useEffect, useRef } from 'react';

interface SphericalConstellationProps {
  nodeCount?: number;
  className?: string;
  accentColor?: string;
  secondaryColor?: string;
}

interface SphereNode {
  x: number;
  y: number;
  z: number;
  twinklePhase: number;
  twinkleSpeed: number;
  size: number;
  isAccent: boolean;
}

interface RippleWave {
  ox: number;
  oy: number;
  oz: number;
  startTime: number;
  duration: number;
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const cleaned = hex.replace('#', '').trim();
  if (cleaned.length === 6) {
    const r = parseInt(cleaned.slice(0, 2), 16);
    const g = parseInt(cleaned.slice(2, 4), 16);
    const b = parseInt(cleaned.slice(4, 6), 16);
    if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) return { r, g, b };
  }
  return { r: 4, g: 191, b: 85 };
}

export function SphericalConstellation({
  nodeCount = 340,
  className = '',
  accentColor = '#04BF55',
  secondaryColor = '#059644',
}: SphericalConstellationProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const accentRgb = hexToRgb(accentColor);
    const secondaryRgb = hexToRgb(secondaryColor);
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;

    // 1. Distribute 340+ glowing nodes across a unit sphere using a Fibonacci lattice
    const count = Math.max(300, nodeCount);
    const nodes: SphereNode[] = [];
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));

    for (let i = 0; i < count; i++) {
      const y = 1 - (i / (count - 1)) * 2;
      const radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
      const theta = goldenAngle * i;
      const x = Math.cos(theta) * radiusAtY;
      const z = Math.sin(theta) * radiusAtY;

      nodes.push({
        x,
        y,
        z,
        twinklePhase: (i * 1.73) % (Math.PI * 2),
        twinkleSpeed: 1.2 + ((i * 7) % 19) * 0.12,
        size: i % 11 === 0 ? 2.2 : i % 4 === 0 ? 1.55 : 1.05,
        isAccent: i % 5 === 0,
      });
    }

    // 2. Precompute nearest-neighbor filaments + cross-globe chords
    const neighbors: Array<[number, number]> = [];
    const chords: Array<[number, number]> = [];

    for (let i = 0; i < count; i++) {
      const a = nodes[i];
      const nearest: Array<{ idx: number; d2: number }> = [];
      for (let j = i + 1; j < count; j++) {
        const b = nodes[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dz = a.z - b.z;
        const d2 = dx * dx + dy * dy + dz * dz;
        if (d2 < 0.095) {
          nearest.push({ idx: j, d2 });
        }
      }
      nearest.sort((u, v) => u.d2 - v.d2);
      for (let k = 0; k < Math.min(3, nearest.length); k++) {
        neighbors.push([i, nearest[k].idx]);
      }
      // Subtle cross-globe chords linking distant hubs
      if (i % 29 === 0) {
        const opposite = (i + Math.floor(count * 0.43)) % count;
        chords.push([i, opposite]);
      }
    }

    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      const rect = canvas.parentElement?.getBoundingClientRect();
      width = Math.max(1, rect?.width || window.innerWidth);
      height = Math.max(1, rect?.height || window.innerHeight);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
    };
    resize();

    const pointer = { x: 0, y: 0, targetX: 0, targetY: 0, active: false };
    const ripples: RippleWave[] = [];

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / Math.max(1, rect.width) - 0.5) * 2;
      const ny = ((e.clientY - rect.top) / Math.max(1, rect.height) - 0.5) * 2;
      pointer.targetX = Math.max(-1, Math.min(1, nx));
      pointer.targetY = Math.max(-1, Math.min(1, ny));
      pointer.active = true;
    };

    const onPointerDown = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const cx = rect.left + rect.width * 0.5;
      const cy = rect.top + rect.height * 0.5;
      const sphereRadius = Math.min(width, height) * 0.42;
      let vx = (e.clientX - cx) / Math.max(1, sphereRadius);
      let vy = (e.clientY - cy) / Math.max(1, sphereRadius);
      const lenSq = vx * vx + vy * vy;
      let vz = 1;
      if (lenSq > 1) {
        const inv = 1 / Math.sqrt(lenSq);
        vx *= inv;
        vy *= inv;
        vz = 0.05;
      } else {
        vz = Math.sqrt(Math.max(0.01, 1 - lenSq));
      }
      const nLen = Math.hypot(vx, vy, vz);
      ripples.push({
        ox: vx / nLen,
        oy: vy / nLen,
        oz: vz / nLen,
        startTime: performance.now(),
        duration: 1850,
      });
      if (ripples.length > 5) ripples.shift();
    };

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });
    window.addEventListener('pointerdown', onPointerDown, { passive: true });

    let rafId = 0;
    const projectedX = new Float32Array(count);
    const projectedY = new Float32Array(count);
    const projectedZ = new Float32Array(count);
    const rippleBoost = new Float32Array(count);
    const worldX = new Float32Array(count);
    const worldY = new Float32Array(count);
    const worldZ = new Float32Array(count);

    const draw = (now: number) => {
      const t = now * 0.001;
      pointer.x += (pointer.targetX - pointer.x) * 0.06;
      pointer.y += (pointer.targetY - pointer.y) * 0.06;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      const radius = Math.min(width, height) * 0.42;
      const centerX = width * 0.5 + pointer.x * 26;
      const centerY = height * 0.5 + pointer.y * 18;
      const focal = radius * 2.6;

      // Forward axial tilt (~23.4 deg) + smooth pointer-proximity parallax
      const yaw = (reducedMotion ? 0.4 : t * 0.13) + pointer.x * 0.34;
      const pitch = 0.41 + pointer.y * 0.24;
      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const cosP = Math.cos(pitch);
      const sinP = Math.sin(pitch);

      // Prune expired ripples
      for (let r = ripples.length - 1; r >= 0; r--) {
        if (now - ripples[r].startTime > ripples[r].duration) {
          ripples.splice(r, 1);
        }
      }

      for (let i = 0; i < count; i++) {
        const n = nodes[i];
        // Rotate around Y then forward axial tilt around X
        const rx = n.x * cosY - n.z * sinY;
        const rz1 = n.x * sinY + n.z * cosY;
        const ry = n.y * cosP - rz1 * sinP;
        const rz = n.y * sinP + rz1 * cosP;

        worldX[i] = rx;
        worldY[i] = ry;
        worldZ[i] = rz;

        // Calculate expanding spherical ripple pulse wave intensity
        let boost = 0;
        for (let r = 0; r < ripples.length; r++) {
          const rip = ripples[r];
          const p = (now - rip.startTime) / rip.duration;
          const dot = Math.max(-1, Math.min(1, rx * rip.ox + ry * rip.oy + rz * rip.oz));
          const angularDist = Math.acos(dot); // 0 .. PI
          const waveFront = p * Math.PI * 1.15;
          const band = Math.exp(-Math.pow((angularDist - waveFront) / 0.22, 2));
          const fade = 1 - p;
          boost = Math.max(boost, band * fade);
        }
        rippleBoost[i] = boost;

        const scale = focal / (focal - rz * radius);
        const expand = 1 + boost * 0.045;
        projectedX[i] = centerX + rx * radius * expand * scale;
        projectedY[i] = centerY + ry * radius * expand * scale;
        projectedZ[i] = rz;
      }

      // Draw cross-globe chords (deep, very subtle)
      ctx.lineWidth = 0.7;
      for (let c = 0; c < chords.length; c++) {
        const [a, b] = chords[c];
        const avgZ = (projectedZ[a] + projectedZ[b]) * 0.5;
        const boost = Math.max(rippleBoost[a], rippleBoost[b]);
        const alpha = Math.max(0.03, (avgZ + 1) * 0.045) + boost * 0.35;
        ctx.strokeStyle =
          boost > 0.15
            ? `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${alpha})`
            : `rgba(${secondaryRgb.r}, ${secondaryRgb.g}, ${secondaryRgb.b}, ${alpha})`;
        ctx.beginPath();
        ctx.moveTo(projectedX[a], projectedY[a]);
        ctx.quadraticCurveTo(centerX, centerY, projectedX[b], projectedY[b]);
        ctx.stroke();
      }

      // Draw nearest-neighbor filaments
      ctx.lineWidth = 0.8;
      for (let f = 0; f < neighbors.length; f++) {
        const [a, b] = neighbors[f];
        const avgZ = (projectedZ[a] + projectedZ[b]) * 0.5;
        if (avgZ < -0.55) continue;
        const depthAlpha = Math.max(0.03, (avgZ + 0.65) * 0.16);
        const boost = Math.max(rippleBoost[a], rippleBoost[b]);
        const alpha = Math.min(0.85, depthAlpha + boost * 0.55);
        const hot = boost > 0.12 || (nodes[a].isAccent && nodes[b].isAccent);
        ctx.strokeStyle = hot
          ? `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${alpha})`
          : `rgba(${secondaryRgb.r}, ${secondaryRgb.g}, ${secondaryRgb.b}, ${alpha * 0.72})`;
        ctx.beginPath();
        ctx.moveTo(projectedX[a], projectedY[a]);
        ctx.lineTo(projectedX[b], projectedY[b]);
        ctx.stroke();
      }

      // Draw glowing star nodes
      for (let i = 0; i < count; i++) {
        const z = projectedZ[i];
        const n = nodes[i];
        const twinkle = reducedMotion ? 0.85 : 0.6 + 0.4 * Math.sin(t * n.twinkleSpeed + n.twinklePhase);
        const depth = Math.max(0.12, (z + 1.15) * 0.45);
        const boost = rippleBoost[i];
        const alpha = Math.min(1, depth * twinkle + boost * 0.75);
        const r = (n.size + boost * 2.2) * (0.65 + (z + 1) * 0.28);

        const px = projectedX[i];
        const py = projectedY[i];

        if (n.isAccent || boost > 0.18) {
          ctx.fillStyle = accentColor;
          ctx.globalAlpha = alpha * 0.25;
          ctx.beginPath();
          ctx.arc(px, py, r * 3.1, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.fillStyle = boost > 0.2 || n.isAccent ? accentColor : secondaryColor;
        ctx.globalAlpha = alpha;
        ctx.beginPath();
        ctx.arc(px, py, r, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.globalAlpha = 1;
      if (!reducedMotion) {
        rafId = requestAnimationFrame(draw);
      }
    };

    if (reducedMotion) {
      draw(performance.now());
    } else {
      rafId = requestAnimationFrame(draw);
    }

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerdown', onPointerDown);
    };
  }, [nodeCount, accentColor, secondaryColor]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className={`pointer-events-none fixed inset-0 z-0 ${className}`}
    />
  );
}

export default SphericalConstellation;
