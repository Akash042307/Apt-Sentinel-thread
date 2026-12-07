import { useEffect, useId, useMemo, useRef, useState } from 'react';

export interface SimpleGraphDataPoint {
  value: number;
  label?: string;
  secondaryValue?: number;
}

export interface SimpleGraphProps {
  data: SimpleGraphDataPoint[];
  lineColor?: string;
  dotColor?: string;
  secondaryLineColor?: string;
  secondaryLabel?: string;
  primaryLabel?: string;
  width?: string | number;
  height?: string | number;
  animationDuration?: number;
  showGrid?: boolean;
  gridStyle?: 'solid' | 'dashed' | 'dotted';
  gridLines?: 'vertical' | 'horizontal' | 'both';
  gridLineThickness?: number;
  gridColor?: string;
  showDots?: boolean;
  dotSize?: number;
  dotHoverGlow?: boolean;
  curved?: boolean;
  gradientFade?: boolean;
  graphLineThickness?: number;
  calculatePercentageDifference?: boolean;
  animateOnScroll?: boolean;
  className?: string;
}

interface Coord {
  x: number;
  y: number;
  value: number;
  label: string;
}

function buildSmoothPath(points: Coord[], curved: boolean): string {
  if (points.length === 0) return '';
  if (points.length === 1) {
    return `M ${points[0].x} ${points[0].y}`;
  }
  if (!curved || points.length === 2) {
    return points.map((p, idx) => `${idx === 0 ? 'M' : 'L'} ${p.x.toFixed(2)} ${p.y.toFixed(2)}`).join(' ');
  }

  // Catmull-Rom to cubic Bezier conversion for smooth, overshoot-safe curves
  let d = `M ${points[0].x.toFixed(2)} ${points[0].y.toFixed(2)}`;
  const tension = 0.2;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[Math.max(0, i - 1)];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[Math.min(points.length - 1, i + 2)];

    const cp1x = p1.x + (p2.x - p0.x) * tension;
    const cp1y = p1.y + (p2.y - p0.y) * tension;
    const cp2x = p2.x - (p3.x - p1.x) * tension;
    const cp2y = p2.y - (p3.y - p1.y) * tension;

    d += ` C ${cp1x.toFixed(2)} ${cp1y.toFixed(2)}, ${cp2x.toFixed(2)} ${cp2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }
  return d;
}

function buildAreaPath(linePath: string, points: Coord[], bottomY: number): string {
  if (points.length < 2 || !linePath) return '';
  const first = points[0];
  const last = points[points.length - 1];
  return `${linePath} L ${last.x.toFixed(2)} ${bottomY.toFixed(2)} L ${first.x.toFixed(2)} ${bottomY.toFixed(2)} Z`;
}

export function SimpleGraph({
  data,
  lineColor = '#04BF55',
  dotColor,
  secondaryLineColor = '#FFFFFF',
  primaryLabel = 'Events',
  secondaryLabel = 'Detections',
  width = '100%',
  height = '100%',
  animationDuration = 1.4,
  showGrid = true,
  gridStyle = 'dashed',
  gridLines = 'both',
  gridLineThickness = 1,
  gridColor = 'rgba(4, 191, 85, 0.16)',
  showDots = true,
  dotSize = 5,
  dotHoverGlow = true,
  curved = true,
  gradientFade = true,
  graphLineThickness = 2.5,
  calculatePercentageDifference = false,
  animateOnScroll = false,
  className = '',
}: SimpleGraphProps) {
  const uid = useId().replace(/:/g, '');
  const containerRef = useRef<HTMLDivElement | null>(null);
  const primaryPathRef = useRef<SVGPathElement | null>(null);
  const secondaryPathRef = useRef<SVGPathElement | null>(null);

  const [size, setSize] = useState({ w: 480, h: 240 });
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [inView, setInView] = useState(!animateOnScroll);
  const [drawProgress, setDrawProgress] = useState(1);

  const effectiveDotColor = dotColor || lineColor;
  const hasSecondary = useMemo(
    () => data.some((d) => typeof d.secondaryValue === 'number'),
    [data],
  );

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 10 && rect.height > 10) {
        setSize({ w: Math.round(rect.width), h: Math.round(rect.height) });
      }
    };
    update();
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(update) : null;
    ro?.observe(el);
    return () => ro?.disconnect();
  }, []);

  useEffect(() => {
    if (!animateOnScroll) {
      setInView(true);
      return;
    }
    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      setInView(true);
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setInView(true);
          io.disconnect();
        }
      },
      { threshold: 0.15 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [animateOnScroll]);

  const PAD = { top: 18, right: 18, bottom: 28, left: 36 };
  const plotW = Math.max(40, size.w - PAD.left - PAD.right);
  const plotH = Math.max(40, size.h - PAD.top - PAD.bottom);
  const bottomY = PAD.top + plotH;

  const { maxVal, primaryCoords, secondaryCoords, yTicks } = useMemo(() => {
    const allVals = data.flatMap((d) =>
      typeof d.secondaryValue === 'number' ? [d.value, d.secondaryValue] : [d.value],
    );
    const rawMax = Math.max(1, ...allVals);
    // Nice ceiling
    const maxV = rawMax <= 5 ? rawMax : Math.ceil(rawMax * 1.12);
    const n = data.length;

    const getX = (idx: number) =>
      n <= 1 ? PAD.left + plotW * 0.5 : PAD.left + (idx / (n - 1)) * plotW;
    const getY = (v: number) => PAD.top + plotH - (Math.max(0, v) / maxV) * plotH;

    const pCoords: Coord[] = data.map((d, i) => ({
      x: getX(i),
      y: getY(d.value),
      value: d.value,
      label: d.label ?? `#${i + 1}`,
    }));

    const sCoords: Coord[] = hasSecondary
      ? data.map((d, i) => ({
          x: getX(i),
          y: getY(d.secondaryValue ?? 0),
          value: d.secondaryValue ?? 0,
          label: d.label ?? `#${i + 1}`,
        }))
      : [];

    const ticks = [0, 0.33, 0.66, 1].map((t) => ({
      y: PAD.top + plotH * (1 - t),
      label: Math.round(maxV * t),
    }));

    return { maxVal: maxV, primaryCoords: pCoords, secondaryCoords: sCoords, yTicks: ticks };
  }, [data, hasSecondary, plotW, plotH, PAD.left, PAD.top]);

  const primaryPath = useMemo(() => buildSmoothPath(primaryCoords, curved), [primaryCoords, curved]);
  const primaryArea = useMemo(
    () => (gradientFade ? buildAreaPath(primaryPath, primaryCoords, bottomY) : ''),
    [gradientFade, primaryPath, primaryCoords, bottomY],
  );

  const secondaryPath = useMemo(
    () => (hasSecondary ? buildSmoothPath(secondaryCoords, curved) : ''),
    [hasSecondary, secondaryCoords, curved],
  );
  const secondaryArea = useMemo(
    () => (gradientFade && hasSecondary ? buildAreaPath(secondaryPath, secondaryCoords, bottomY) : ''),
    [gradientFade, hasSecondary, secondaryPath, secondaryCoords, bottomY],
  );

  // Smooth stroke-draw animation whenever data changes or enters viewport
  const dataSignature = useMemo(
    () => data.map((d) => `${d.label}:${d.value}:${d.secondaryValue ?? ''}`).join('|'),
    [data],
  );

  useEffect(() => {
    if (!inView) return;
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
    if (reduced || animationDuration <= 0) {
      setDrawProgress(1);
      return;
    }

    let rafId = 0;
    const start = performance.now();
    const durationMs = Math.max(250, animationDuration * 1000);
    setDrawProgress(0);

    const step = (now: number) => {
      const t = Math.min(1, (now - start) / durationMs);
      // Cubic ease-out
      const eased = 1 - Math.pow(1 - t, 3);
      setDrawProgress(eased);
      if (t < 1) {
        rafId = requestAnimationFrame(step);
      }
    };
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [inView, animationDuration, dataSignature]);

  const primaryLen = primaryPathRef.current?.getTotalLength?.() || 1000;
  const secondaryLen = secondaryPathRef.current?.getTotalLength?.() || 1000;

  const dashArrayForGrid =
    gridStyle === 'dashed' ? '4 4' : gridStyle === 'dotted' ? '1.5 3.5' : undefined;

  const xLabelIndices = useMemo(() => {
    const n = primaryCoords.length;
    if (n <= 5) return primaryCoords.map((_, i) => i);
    const step = Math.ceil(n / 5);
    const idxs: number[] = [];
    for (let i = 0; i < n; i += step) idxs.push(i);
    if (idxs[idxs.length - 1] !== n - 1) idxs.push(n - 1);
    return idxs;
  }, [primaryCoords]);

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (primaryCoords.length === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left;
    let bestIdx = 0;
    let bestDist = Infinity;
    for (let i = 0; i < primaryCoords.length; i++) {
      const dist = Math.abs(primaryCoords[i].x - px);
      if (dist < bestDist) {
        bestDist = dist;
        bestIdx = i;
      }
    }
    setHoveredIdx(bestIdx);
  };

  const hoveredPrimary = hoveredIdx !== null ? primaryCoords[hoveredIdx] : null;
  const hoveredSecondary =
    hoveredIdx !== null && hasSecondary ? secondaryCoords[hoveredIdx] : null;

  const pctDiff = useMemo(() => {
    if (!calculatePercentageDifference || hoveredIdx === null || hoveredIdx === 0) return null;
    const prev = primaryCoords[hoveredIdx - 1]?.value ?? 0;
    const curr = primaryCoords[hoveredIdx]?.value ?? 0;
    if (prev === 0) return curr > 0 ? '+100%' : '0%';
    const diff = ((curr - prev) / prev) * 100;
    return `${diff >= 0 ? '+' : ''}${diff.toFixed(1)}%`;
  }, [calculatePercentageDifference, hoveredIdx, primaryCoords]);

  return (
    <div
      ref={containerRef}
      style={{ width, height }}
      className={`relative select-none ${className}`}
    >
      <svg
        width={size.w}
        height={size.h}
        viewBox={`0 0 ${size.w} ${size.h}`}
        className="block w-full h-full overflow-visible"
        onPointerMove={handlePointerMove}
        onPointerLeave={() => setHoveredIdx(null)}
      >
        <defs>
          <linearGradient id={`sg-grad-1-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={lineColor} stopOpacity="0.28" />
            <stop offset="100%" stopColor={lineColor} stopOpacity="0.01" />
          </linearGradient>
          <linearGradient id={`sg-grad-2-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={secondaryLineColor} stopOpacity="0.24" />
            <stop offset="100%" stopColor={secondaryLineColor} stopOpacity="0.01" />
          </linearGradient>
          <filter id={`sg-glow-${uid}`} x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="3.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Gridlines */}
        {showGrid && (
          <g>
            {(gridLines === 'horizontal' || gridLines === 'both') &&
              yTicks.map((tick, idx) => (
                <line
                  key={`h-${idx}`}
                  x1={PAD.left}
                  y1={tick.y}
                  x2={PAD.left + plotW}
                  y2={tick.y}
                  stroke={gridColor}
                  strokeWidth={gridLineThickness}
                  strokeDasharray={dashArrayForGrid}
                  strokeOpacity={0.75}
                />
              ))}
            {(gridLines === 'vertical' || gridLines === 'both') &&
              xLabelIndices.map((idx) => {
                const coord = primaryCoords[idx];
                if (!coord) return null;
                return (
                  <line
                    key={`v-${idx}`}
                    x1={coord.x}
                    y1={PAD.top}
                    x2={coord.x}
                    y2={bottomY}
                    stroke={gridColor}
                    strokeWidth={gridLineThickness}
                    strokeDasharray={dashArrayForGrid}
                    strokeOpacity={0.45}
                  />
                );
              })}
          </g>
        )}

        {/* Y-axis numeric labels */}
        <g>
          {yTicks.map((tick, idx) => (
            <text
              key={`yt-${idx}`}
              x={PAD.left - 8}
              y={tick.y + 3.5}
              textAnchor="end"
              fill="rgba(235, 245, 238, 0.68)"
              fontSize={10}
              fontFamily="'JetBrains Mono', ui-monospace, monospace"
            >
              {tick.label}
            </text>
          ))}
        </g>

        {/* X-axis date/category labels */}
        <g>
          {xLabelIndices.map((idx) => {
            const coord = primaryCoords[idx];
            if (!coord) return null;
            return (
              <text
                key={`xt-${idx}`}
                x={coord.x}
                y={bottomY + 16}
                textAnchor="middle"
                fill={hoveredIdx === idx ? '#12DB69' : 'rgba(235, 245, 238, 0.68)'}
                fontSize={10}
                fontFamily="'JetBrains Mono', ui-monospace, monospace"
              >
                {coord.label.length > 10 ? coord.label.slice(5) : coord.label}
              </text>
            );
          })}
        </g>

        {/* Gradient Area Fills */}
        {gradientFade && primaryArea && (
          <path
            d={primaryArea}
            fill={`url(#sg-grad-1-${uid})`}
            style={{ opacity: drawProgress }}
          />
        )}
        {gradientFade && hasSecondary && secondaryArea && (
          <path
            d={secondaryArea}
            fill={`url(#sg-grad-2-${uid})`}
            style={{ opacity: drawProgress }}
          />
        )}

        {/* Hover vertical crosshair */}
        {hoveredPrimary && (
          <line
            x1={hoveredPrimary.x}
            y1={PAD.top}
            x2={hoveredPrimary.x}
            y2={bottomY}
            stroke="#04BF55"
            strokeWidth={1}
            strokeDasharray="3 3"
            strokeOpacity={0.65}
          />
        )}

        {/* Primary Animated Line */}
        {primaryPath && (
          <path
            ref={primaryPathRef}
            d={primaryPath}
            fill="none"
            stroke={lineColor}
            strokeWidth={graphLineThickness}
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeDasharray={primaryLen}
            strokeDashoffset={primaryLen * (1 - drawProgress)}
          />
        )}

        {/* Secondary Animated Line (when dual-series telemetry is passed) */}
        {hasSecondary && secondaryPath && (
          <path
            ref={secondaryPathRef}
            d={secondaryPath}
            fill="none"
            stroke={secondaryLineColor}
            strokeWidth={graphLineThickness}
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeDasharray={secondaryLen}
            strokeDashoffset={secondaryLen * (1 - drawProgress)}
          />
        )}

        {/* Interactive Data Point Dots */}
        {showDots &&
          primaryCoords.map((pt, idx) => {
            const isHovered = hoveredIdx === idx;
            const visible = drawProgress >= (primaryCoords.length <= 1 ? 0.2 : idx / (primaryCoords.length - 1)) * 0.92;
            return (
              <g key={`pdot-${idx}`} style={{ opacity: visible ? 1 : 0, transition: 'opacity 180ms ease' }}>
                {dotHoverGlow && isHovered && (
                  <circle
                    cx={pt.x}
                    cy={pt.y}
                    r={dotSize + 5}
                    fill={effectiveDotColor}
                    fillOpacity={0.28}
                    filter={`url(#sg-glow-${uid})`}
                  />
                )}
                <circle
                  cx={pt.x}
                  cy={pt.y}
                  r={isHovered ? dotSize * 0.75 : dotSize * 0.55}
                  fill="#040B06"
                  stroke={effectiveDotColor}
                  strokeWidth={isHovered ? 2.5 : 2}
                />
              </g>
            );
          })}

        {showDots &&
          hasSecondary &&
          secondaryCoords.map((pt, idx) => {
            const isHovered = hoveredIdx === idx;
            const visible =
              drawProgress >= (secondaryCoords.length <= 1 ? 0.2 : idx / (secondaryCoords.length - 1)) * 0.92;
            return (
              <g key={`sdot-${idx}`} style={{ opacity: visible ? 1 : 0, transition: 'opacity 180ms ease' }}>
                {dotHoverGlow && isHovered && (
                  <circle
                    cx={pt.x}
                    cy={pt.y}
                    r={dotSize + 5}
                    fill={secondaryLineColor}
                    fillOpacity={0.28}
                    filter={`url(#sg-glow-${uid})`}
                  />
                )}
                <circle
                  cx={pt.x}
                  cy={pt.y}
                  r={isHovered ? dotSize * 0.75 : dotSize * 0.55}
                  fill="#040B06"
                  stroke={secondaryLineColor}
                  strokeWidth={isHovered ? 2.5 : 2}
                />
              </g>
            );
          })}
      </svg>

      {/* Hover Tooltip */}
      {hoveredPrimary && (
        <div
          className="pointer-events-none absolute top-2 z-20 px-2.5 py-1.5 rounded bg-[#09180F]/95 border border-[#04BF55]/45 shadow-lg text-xs text-[#EBF5EE] whitespace-nowrap"
          style={{
            left: `${Math.min(Math.max(hoveredPrimary.x, 70), size.w - 70)}px`,
            transform: 'translateX(-50%)',
          }}
        >
          <div className="font-mono text-[11px] text-[#12DB69]/85 mb-0.5">{hoveredPrimary.label}</div>
          <div className="flex items-center gap-2 font-mono tabular-nums">
            <span className="inline-block w-2 h-2 rounded-full" style={{ backgroundColor: lineColor }} />
            <span>{primaryLabel}:</span>
            <span className="font-semibold text-[#12DB69]">{hoveredPrimary.value}</span>
            {pctDiff && <span className="text-[#FFFFFF]">({pctDiff})</span>}
          </div>
          {hoveredSecondary && (
            <div className="flex items-center gap-2 font-mono tabular-nums">
              <span className="inline-block w-2 h-2 rounded-full" style={{ backgroundColor: secondaryLineColor }} />
              <span>{secondaryLabel}:</span>
              <span className="font-semibold text-[#FFFFFF]">{hoveredSecondary.value}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default SimpleGraph;
