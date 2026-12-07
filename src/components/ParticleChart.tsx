import { useEffect, useMemo, useRef, useState } from 'react';

export interface ParticleChartItem {
  label: string;
  value: number;
  color?: string;
}

export interface ParticleChartProps {
  data: ParticleChartItem[];
  unit?: string;
  accentColor?: string;
  secondaryColor?: string;
  height?: number | string;
  className?: string;
  /** Optional value formatter for tooltips and tube readouts */
  formatValue?: (value: number) => string;
}

interface Grain {
  x: number;
  y: number;
  vx: number;
  vy: number;
  barIndex: number;
  targetBarIndex: number;
  radius: number;
  color: string;
  alpha: number;
  mode: 'pouring' | 'settled' | 'flowing';
}

interface TubeGeometry {
  x: number;
  y: number;
  w: number;
  h: number;
  fillRatio: number;
  color: string;
  label: string;
  value: number;
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const clean = hex.replace('#', '').trim();
  if (clean.length === 3) {
    return {
      r: parseInt(clean[0] + clean[0], 16) || 4,
      g: parseInt(clean[1] + clean[1], 16) || 191,
      b: parseInt(clean[2] + clean[2], 16) || 85,
    };
  }
  if (clean.length === 6) {
    return {
      r: parseInt(clean.slice(0, 2), 16) || 4,
      g: parseInt(clean.slice(2, 4), 16) || 191,
      b: parseInt(clean.slice(4, 6), 16) || 85,
    };
  }
  return { r: 4, g: 191, b: 85 };
}

function shadeRgb(rgb: { r: number; g: number; b: number }, factor: number): string {
  const clamp = (n: number) => Math.max(0, Math.min(255, Math.round(n)));
  return `rgb(${clamp(rgb.r * factor)}, ${clamp(rgb.g * factor)}, ${clamp(rgb.b * factor)})`;
}

export function ParticleChart({
  data,
  unit = '',
  accentColor = '#04BF55',
  secondaryColor = '#059644',
  className = '',
  formatValue,
}: ParticleChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const hoveredIdxRef = useRef<number | null>(null);
  hoveredIdxRef.current = hoveredIdx;

  const maxVal = useMemo(() => {
    const m = Math.max(1, ...data.map((d) => Math.max(0, d.value)));
    return m;
  }, [data]);

  const dataKey = useMemo(
    () => data.map((d) => `${d.label}:${d.value}:${d.color ?? ''}`).join('|'),
    [data],
  );

  // Keep latest data & geometries accessible for pointer interactions and dynamic reflows
  const tubesRef = useRef<TubeGeometry[]>([]);
  const grainsRef = useRef<Grain[]>([]);
  const prevValuesRef = useRef<number[]>([]);

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas || data.length === 0) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
    let width = 1;
    let height = 1;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const PAD_TOP = 18;
    const PAD_BOTTOM = 30;
    const PAD_X = 12;

    const computeTubes = () => {
      const n = data.length;
      const plotW = Math.max(40, width - PAD_X * 2);
      const plotH = Math.max(40, height - PAD_TOP - PAD_BOTTOM);
      const slotW = plotW / n;
      const tubeW = Math.max(16, Math.min(54, slotW * 0.62));

      tubesRef.current = data.map((item, idx) => {
        const cx = PAD_X + slotW * idx + slotW * 0.5;
        const fillRatio = Math.max(0.04, Math.min(1, item.value / maxVal));
        const defaultColor = idx % 2 === 0 ? accentColor : secondaryColor;
        return {
          x: cx - tubeW * 0.5,
          y: PAD_TOP,
          w: tubeW,
          h: plotH,
          fillRatio,
          color: item.color || defaultColor,
          label: item.label,
          value: item.value,
        };
      });
    };

    const makeGrain = (
      barIndex: number,
      mode: Grain['mode'],
      overrideX?: number,
      overrideY?: number,
      targetBarIndex = barIndex,
    ): Grain => {
      const tube = tubesRef.current[barIndex] ?? tubesRef.current[0];
      const rgb = hexToRgb(tube.color);
      const shade = 0.8 + Math.random() * 0.45;
      const fillTop = tube.y + tube.h * (1 - tube.fillRatio);
      const x =
        overrideX ??
        tube.x + 4 + Math.random() * Math.max(4, tube.w - 8);
      const y =
        overrideY ??
        (mode === 'pouring'
          ? tube.y - 6 - Math.random() * 60
          : fillTop + Math.random() * Math.max(2, tube.h * tube.fillRatio - 4));

      return {
        x,
        y,
        vx: (Math.random() - 0.5) * 18,
        vy: mode === 'pouring' ? 45 + Math.random() * 80 : 0,
        barIndex,
        targetBarIndex,
        radius: 1.4 + Math.random() * 1.4,
        color: shadeRgb(rgb, shade),
        alpha: 0.72 + Math.random() * 0.28,
        mode,
      };
    };

    const seedGrains = (isUpdate: boolean) => {
      const tubes = tubesRef.current;
      if (tubes.length === 0) return;

      const prevVals = prevValuesRef.current;
      const nextGrains: Grain[] = [];

      // Total particles budget scaled for crisp 60fps rendering
      const totalTargetParticles = Math.min(480, Math.max(90, tubes.length * 46));
      const sumValues = Math.max(1, tubes.reduce((acc, t) => acc + Math.max(0.1, t.fillRatio), 0));

      tubes.forEach((tube, idx) => {
        const count = Math.max(10, Math.round((tube.fillRatio / sumValues) * totalTargetParticles));
        const prevVal = prevVals[idx];
        const increased = isUpdate && prevVal !== undefined && tube.value > prevVal;

        for (let i = 0; i < count; i++) {
          if (reducedMotion) {
            nextGrains.push(makeGrain(idx, 'settled'));
          } else if (increased && i > count * 0.65 && tubes.length > 1) {
            // Pour and flow from neighbor bars into growing bar
            const donorIdx = idx > 0 ? idx - 1 : idx + 1;
            const donor = tubes[donorIdx];
            const donorBaseY = donor.y + donor.h - 6 - Math.random() * 14;
            nextGrains.push(
              makeGrain(
                donorIdx,
                'flowing',
                donor.x + donor.w * 0.5,
                donorBaseY,
                idx,
              ),
            );
          } else {
            // Initial pour animation into each glass tube
            nextGrains.push(
              makeGrain(
                idx,
                !isUpdate || i > count * 0.6 ? 'pouring' : 'settled',
              ),
            );
          }
        }
      });

      grainsRef.current = nextGrains;
      prevValuesRef.current = tubes.map((t) => t.value);
    };

    const resize = () => {
      const rect = container.getBoundingClientRect();
      width = Math.max(120, Math.round(rect.width));
      height = Math.max(140, Math.round(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      computeTubes();
      seedGrains(prevValuesRef.current.length === data.length);
    };

    resize();

    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resize) : null;
    ro?.observe(container);

    let rafId = 0;
    let lastTime = performance.now();
    let flowSpawnTimer = 0;

    const draw = (dt: number, now: number) => {
      const tubes = tubesRef.current;
      const grains = grainsRef.current;
      const activeHover = hoveredIdxRef.current;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      if (tubes.length === 0) return;

      // 1. Subtle horizontal reference gridlines
      ctx.strokeStyle = 'rgba(4, 191, 85, 0.14)';
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      const baseBottom = tubes[0].y + tubes[0].h;
      const plotH = tubes[0].h;
      for (let step = 0; step <= 3; step++) {
        const gy = Math.round(tubes[0].y + (plotH * step) / 3) + 0.5;
        ctx.beginPath();
        ctx.moveTo(PAD_X, gy);
        ctx.lineTo(width - PAD_X, gy);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // 2. Inter-bar glass siphon conduit channel along base connecting tubes
      if (tubes.length > 1) {
        const firstTube = tubes[0];
        const lastTube = tubes[tubes.length - 1];
        const channelY = baseBottom - 4;
        ctx.fillStyle = 'rgba(4, 191, 85, 0.08)';
        ctx.fillRect(
          firstTube.x + firstTube.w * 0.5,
          channelY - 3,
          lastTube.x + lastTube.w * 0.5 - (firstTube.x + firstTube.w * 0.5),
          6,
        );
        ctx.strokeStyle = 'rgba(4, 191, 85, 0.22)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(firstTube.x + firstTube.w * 0.5, channelY - 3);
        ctx.lineTo(lastTube.x + lastTube.w * 0.5, channelY - 3);
        ctx.moveTo(firstTube.x + firstTube.w * 0.5, channelY + 3);
        ctx.lineTo(lastTube.x + lastTube.w * 0.5, channelY + 3);
        ctx.stroke();
      }

      // 3. Draw glass tubes back wall + volumetric sand base gradient inside each tube
      for (let i = 0; i < tubes.length; i++) {
        const t = tubes[i];
        const isHovered = activeHover === i;
        const fillH = Math.max(6, t.h * t.fillRatio);
        const fillTop = t.y + t.h - fillH;
        const rgb = hexToRgb(t.color);

        // Glass tube interior tint
        ctx.fillStyle = isHovered ? 'rgba(4, 191, 85, 0.14)' : 'rgba(4, 191, 85, 0.06)';
        ctx.beginPath();
        ctx.roundRect(t.x, t.y, t.w, t.h, 6);
        ctx.fill();

        // Compacted sand column glow beneath active particles
        const sandGrad = ctx.createLinearGradient(0, fillTop, 0, t.y + t.h);
        sandGrad.addColorStop(0, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${isHovered ? 0.42 : 0.3})`);
        sandGrad.addColorStop(1, `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${isHovered ? 0.72 : 0.58})`);

        ctx.save();
        ctx.beginPath();
        ctx.roundRect(t.x + 1.5, t.y + 1.5, t.w - 3, t.h - 3, 5);
        ctx.clip();

        // Slight granular mound peak at top of sand column
        ctx.fillStyle = sandGrad;
        ctx.beginPath();
        ctx.moveTo(t.x, t.y + t.h);
        ctx.lineTo(t.x, fillTop + 3);
        ctx.quadraticCurveTo(t.x + t.w * 0.5, fillTop - 4, t.x + t.w, fillTop + 3);
        ctx.lineTo(t.x + t.w, t.y + t.h);
        ctx.closePath();
        ctx.fill();

        // Crisp illuminated sand meniscus line
        ctx.strokeStyle = `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${isHovered ? 0.95 : 0.75})`;
        ctx.lineWidth = 1.4;
        ctx.beginPath();
        ctx.moveTo(t.x + 1, fillTop + 3);
        ctx.quadraticCurveTo(t.x + t.w * 0.5, fillTop - 4, t.x + t.w - 1, fillTop + 3);
        ctx.stroke();

        ctx.restore();
      }

      // 4. Periodically emit a subtle inter-bar flow grain + top pour grain so the sand stays alive
      if (!reducedMotion) {
        flowSpawnTimer += dt;
        if (flowSpawnTimer >= 0.09 && grains.length > 0) {
          flowSpawnTimer = 0;
          const settledIndices: number[] = [];
          for (let i = 0; i < grains.length; i++) {
            if (grains[i].mode === 'settled') settledIndices.push(i);
          }
          if (settledIndices.length > 0) {
            const pick = grains[settledIndices[Math.floor(Math.random() * settledIndices.length)]];
            if (tubes.length > 1 && Math.random() > 0.45) {
              // Siphon/flow grain to an adjacent bar
              const dir =
                pick.barIndex === 0
                  ? 1
                  : pick.barIndex === tubes.length - 1
                    ? -1
                    : Math.random() > 0.5
                      ? 1
                      : -1;
              const targetIdx = pick.barIndex + dir;
              const srcTube = tubes[pick.barIndex];
              pick.mode = 'flowing';
              pick.targetBarIndex = targetIdx;
              pick.x = srcTube.x + srcTube.w * 0.5;
              pick.y = srcTube.y + srcTube.h - 4;
              pick.vx = dir * (65 + Math.random() * 55);
              pick.vy = (Math.random() - 0.5) * 8;
            } else {
              // Re-pour from top nozzle into current bar
              const srcTube = tubes[pick.barIndex];
              pick.mode = 'pouring';
              pick.targetBarIndex = pick.barIndex;
              pick.x = srcTube.x + srcTube.w * 0.5 + (Math.random() - 0.5) * (srcTube.w * 0.35);
              pick.y = srcTube.y - 4;
              pick.vx = (Math.random() - 0.5) * 12;
              pick.vy = 55 + Math.random() * 65;
            }
          }
        }
      }

      // 5. Simulate & render sand grains
      for (let i = 0; i < grains.length; i++) {
        const g = grains[i];
        const targetTube = tubes[g.targetBarIndex] ?? tubes[0];
        const fillH = Math.max(6, targetTube.h * targetTube.fillRatio);
        const surfaceY = targetTube.y + targetTube.h - fillH;

        if (!reducedMotion) {
          if (g.mode === 'pouring') {
            g.vy += 380 * dt; // gravity
            g.x += g.vx * dt;
            g.y += g.vy * dt;

            // Keep inside tube walls
            if (g.x < targetTube.x + 3) {
              g.x = targetTube.x + 3;
              g.vx = Math.abs(g.vx) * 0.4;
            } else if (g.x > targetTube.x + targetTube.w - 3) {
              g.x = targetTube.x + targetTube.w - 3;
              g.vx = -Math.abs(g.vx) * 0.4;
            }

            // Settle when reaching sand surface
            const dxNorm = Math.abs((g.x - (targetTube.x + targetTube.w * 0.5)) / (targetTube.w * 0.5));
            const moundOffset = (1 - dxNorm) * 4;
            if (g.y >= surfaceY + 2 - moundOffset) {
              g.y = surfaceY + 2 - moundOffset + Math.random() * Math.max(2, fillH - 6);
              g.vy = 0;
              g.vx = 0;
              g.barIndex = g.targetBarIndex;
              g.mode = 'settled';
            }
          } else if (g.mode === 'flowing') {
            const targetCenterX = targetTube.x + targetTube.w * 0.5;
            const dx = targetCenterX - g.x;
            g.vx = Math.sign(dx) * Math.max(70, Math.min(180, Math.abs(dx) * 3.5));
            g.x += g.vx * dt;
            g.y = targetTube.y + targetTube.h - 4 + Math.sin(now * 0.015 + i) * 1.6;

            if (Math.abs(dx) < 5) {
              g.barIndex = g.targetBarIndex;
              const rgb = hexToRgb(targetTube.color);
              g.color = shadeRgb(rgb, 0.85 + Math.random() * 0.35);
              // Rise up into the target sand column
              g.y = surfaceY + 2 + Math.random() * Math.max(2, fillH - 8);
              g.vx = 0;
              g.vy = 0;
              g.mode = 'settled';
            }
          } else if (activeHover === g.barIndex) {
            // Gentle surface shimmer when hovering a bar
            g.x += Math.sin(now * 0.008 + i) * 4 * dt;
          }
        }

        ctx.globalAlpha = g.alpha;
        ctx.fillStyle = g.color;
        ctx.beginPath();
        ctx.arc(g.x, g.y, g.radius, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      // 6. Glass tube specular highlights, crisp borders, and labels
      ctx.textAlign = 'center';
      for (let i = 0; i < tubes.length; i++) {
        const t = tubes[i];
        const isHovered = activeHover === i;

        // Left specular glass reflection streak
        const glassGrad = ctx.createLinearGradient(t.x, t.y, t.x + t.w * 0.35, t.y);
        glassGrad.addColorStop(0, 'rgba(255, 255, 255, 0.35)');
        glassGrad.addColorStop(1, 'rgba(255, 255, 255, 0)');
        ctx.fillStyle = glassGrad;
        ctx.beginPath();
        ctx.roundRect(t.x + 2, t.y + 2, t.w * 0.28, t.h - 4, 4);
        ctx.fill();

        // Glass tube outer border
        ctx.strokeStyle = isHovered ? accentColor : 'rgba(4, 191, 85, 0.28)';
        ctx.lineWidth = isHovered ? 1.5 : 1;
        ctx.beginPath();
        ctx.roundRect(t.x, t.y, t.w, t.h, 6);
        ctx.stroke();

        // Top value badge above tube
        const valText = formatValue ? formatValue(t.value) : `${t.value}`;
        ctx.font = '600 10px "JetBrains Mono", ui-monospace, monospace';
        ctx.fillStyle = isHovered ? '#FFFFFF' : '#12DB69';
        ctx.fillText(valText, t.x + t.w * 0.5, t.y - 5);

        // X-axis label underneath tube
        ctx.font = '500 10px "DM Sans", system-ui, sans-serif';
        ctx.fillStyle = isHovered ? '#12DB69' : 'rgba(235, 245, 238, 0.78)';
        const maxChars = Math.max(5, Math.floor((t.w + 14) / 6));
        const shortLabel =
          t.label.length > maxChars ? `${t.label.slice(0, Math.max(3, maxChars - 1))}…` : t.label;
        ctx.fillText(shortLabel, t.x + t.w * 0.5, t.y + t.h + 16);
      }
    };

    if (reducedMotion) {
      draw(0, performance.now());
    } else {
      const tick = (now: number) => {
        const dt = Math.min(0.05, (now - lastTime) / 1000);
        lastTime = now;
        draw(dt, now);
        rafId = requestAnimationFrame(tick);
      };
      rafId = requestAnimationFrame(tick);
    }

    return () => {
      cancelAnimationFrame(rafId);
      ro?.disconnect();
    };
  }, [dataKey, maxVal, accentColor, secondaryColor, formatValue]);

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const px = e.clientX - rect.left;
    const idx = tubesRef.current.findIndex((t) => px >= t.x - 8 && px <= t.x + t.w + 8);
    setHoveredIdx(idx >= 0 ? idx : null);
  };

  const handleClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = containerRef.current?.getBoundingClientRect();
    if (!rect) return;
    const px = e.clientX - rect.left;
    const idx = tubesRef.current.findIndex((t) => px >= t.x - 8 && px <= t.x + t.w + 8);
    if (idx < 0) return;
    const tube = tubesRef.current[idx];
    // Agitate grains in clicked tube into a mini pour burst
    let burst = 0;
    for (const g of grainsRef.current) {
      if (g.barIndex === idx && burst < 16) {
        g.mode = 'pouring';
        g.targetBarIndex = idx;
        g.y = tube.y + 4;
        g.x = tube.x + tube.w * 0.5 + (Math.random() - 0.5) * (tube.w * 0.4);
        g.vy = 40 + Math.random() * 80;
        burst++;
      }
    }
  };

  const hoveredTube = hoveredIdx !== null ? tubesRef.current[hoveredIdx] : null;

  return (
    <div
      ref={containerRef}
      onPointerMove={handlePointerMove}
      onPointerLeave={() => setHoveredIdx(null)}
      onClick={handleClick}
      className={`relative w-full h-full select-none cursor-crosshair ${className}`}
    >
      <canvas ref={canvasRef} className="block w-full h-full" />

      {hoveredTube && (
        <div
          className="pointer-events-none absolute top-2 z-20 px-2.5 py-1.5 rounded bg-[#09180F]/95 border border-[#04BF55]/45 shadow-lg text-xs text-[#EBF5EE] whitespace-nowrap"
          style={{
            left: `${Math.min(Math.max(hoveredTube.x + hoveredTube.w * 0.5, 64), (containerRef.current?.clientWidth || 300) - 64)}px`,
            transform: 'translateX(-50%)',
          }}
        >
          <div className="font-semibold text-[#FFFFFF]">{hoveredTube.label}</div>
          <div className="font-mono tabular-nums text-[#12DB69]">
            {formatValue ? formatValue(hoveredTube.value) : hoveredTube.value}
            {unit ? ` ${unit}` : ''}
          </div>
        </div>
      )}
    </div>
  );
}

export default ParticleChart;
