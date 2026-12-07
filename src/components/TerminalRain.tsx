import { useEffect, useRef } from 'react';

export interface TerminalRainProps {
  /** Primary glowing stream color */
  color?: string;
  /** Bright leading glyph color */
  headColor?: string;
  /** Secondary depth-layer color */
  secondaryColor?: string;
  /** Base font size in px for the mid layer (layers scale around this) */
  fontSize?: number;
  /** Fall speed multiplier */
  speed?: number;
  /** Column density multiplier (0.2 - 2.0) */
  density?: number;
  /** Number of parallax depth layers (1 - 4) */
  layers?: number;
  /** Overall canvas opacity */
  opacity?: number;
  /** Custom glyph set or preset */
  charset?: 'terminal' | 'hex' | 'binary' | 'matrix' | string;
  /** Subtle phosphor bloom glow */
  glow?: boolean;
  className?: string;
}

const PRESET_CHARSETS: Record<string, string> = {
  terminal: '0123456789ABCDEF<>/{}[]$#@*+-=;:_~^|',
  hex: '0123456789ABCDEF',
  binary: '01',
  matrix: '0123456789ABCDEF<>/{}[]$#@*+-=;:アイウエオカキクケコサシスセソタチツテト',
};

interface RainStream {
  x: number;
  y: number;
  layer: number;
  fontSize: number;
  speed: number;
  length: number;
  opacity: number;
  glyphs: string[];
  mutateTimer: number;
  mutateInterval: number;
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const cleaned = hex.replace('#', '').trim();
  if (cleaned.length === 3) {
    const r = parseInt(cleaned[0] + cleaned[0], 16);
    const g = parseInt(cleaned[1] + cleaned[1], 16);
    const b = parseInt(cleaned[2] + cleaned[2], 16);
    if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) return { r, g, b };
  }
  if (cleaned.length === 6) {
    const r = parseInt(cleaned.slice(0, 2), 16);
    const g = parseInt(cleaned.slice(2, 4), 16);
    const b = parseInt(cleaned.slice(4, 6), 16);
    if (!Number.isNaN(r) && !Number.isNaN(g) && !Number.isNaN(b)) return { r, g, b };
  }
  return { r: 4, g: 191, b: 85 };
}

export function TerminalRain({
  color = '#04BF55',
  headColor = '#FFFFFF',
  secondaryColor = '#059644',
  fontSize = 13,
  speed = 1,
  density = 1,
  layers = 3,
  opacity = 0.14,
  charset = 'terminal',
  glow = true,
  className = '',
}: TerminalRainProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const chars = PRESET_CHARSETS[charset] || charset || PRESET_CHARSETS.terminal;
    const pickGlyph = () => chars[Math.floor(Math.random() * chars.length)] ?? '0';
    const layerCount = Math.max(1, Math.min(4, Math.round(layers)));
    const primaryRgb = hexToRgb(color);
    const secondaryRgb = hexToRgb(secondaryColor);
    const headRgb = hexToRgb(headColor);
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;

    let width = 1;
    let height = 1;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let streams: RainStream[] = [];

    const pointer = { x: -9999, y: -9999, active: false };

    const buildStreams = () => {
      const next: RainStream[] = [];
      for (let layer = 0; layer < layerCount; layer++) {
        const depthT = layerCount === 1 ? 1 : layer / (layerCount - 1); // 0 = far back, 1 = front
        const layerFont = Math.max(9, Math.round(fontSize * (0.76 + depthT * 0.44)));
        const colStep = Math.max(14, Math.round((layerFont * 1.45) / Math.max(0.25, density)));
        const cols = Math.max(4, Math.floor(width / colStep));

        for (let c = 0; c < cols; c++) {
          // Leave occasional breathing room between columns for layered depth clarity
          if (Math.random() > 0.72 * Math.min(1.25, density)) continue;
          const length = Math.round(7 + Math.random() * (10 + depthT * 8));
          const glyphs = Array.from({ length }, pickGlyph);
          next.push({
            x: c * colStep + colStep * 0.5 + (Math.random() - 0.5) * 4,
            y: Math.random() * (height + length * layerFont) - length * layerFont * 0.5,
            layer,
            fontSize: layerFont,
            speed: (32 + Math.random() * 44) * (0.55 + depthT * 0.85) * speed,
            length,
            opacity: 0.22 + depthT * 0.62,
            glyphs,
            mutateTimer: 0,
            mutateInterval: 0.06 + Math.random() * 0.14,
          });
        }
      }
      // Draw back-to-front so foreground columns layer cleanly over distant ones
      next.sort((a, b) => a.layer - b.layer);
      streams = next;
    };

    const resize = () => {
      const parent = canvas.parentElement;
      const rect = parent?.getBoundingClientRect();
      width = Math.max(1, Math.round(rect?.width || window.innerWidth));
      height = Math.max(1, Math.round(rect?.height || window.innerHeight));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      buildStreams();
    };

    resize();

    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resize) : null;
    if (ro && canvas.parentElement) {
      ro.observe(canvas.parentElement);
    }
    window.addEventListener('resize', resize, { passive: true });

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.active =
        pointer.x >= 0 && pointer.y >= 0 && pointer.x <= rect.width && pointer.y <= rect.height;
    };
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    let rafId = 0;
    let lastTime = performance.now();

    const drawFrame = (dt: number) => {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      let currentLayer = -1;

      for (let i = 0; i < streams.length; i++) {
        const s = streams[i];
        if (s.layer !== currentLayer) {
          currentLayer = s.layer;
          ctx.font = `500 ${s.fontSize}px "JetBrains Mono", ui-monospace, SFMono-Regular, monospace`;
        }

        if (!reducedMotion) {
          s.y += s.speed * dt;
          s.mutateTimer += dt;
          if (s.mutateTimer >= s.mutateInterval) {
            s.mutateTimer = 0;
            const idx = Math.floor(Math.random() * s.glyphs.length);
            s.glyphs[idx] = pickGlyph();
            if (Math.random() > 0.45) {
              s.glyphs[0] = pickGlyph();
            }
          }

          if (s.y - s.length * s.fontSize * 1.18 > height) {
            s.y = -s.fontSize * (1 + Math.random() * 6);
            s.glyphs[0] = pickGlyph();
          }
        }

        const stepY = s.fontSize * 1.18;
        const depthT = layerCount === 1 ? 1 : s.layer / (layerCount - 1);
        const baseRgb = s.layer === 0 && layerCount > 1 ? secondaryRgb : primaryRgb;

        let pointerBoost = 0;
        if (pointer.active) {
          const dx = Math.abs(pointer.x - s.x);
          if (dx < 110) {
            pointerBoost = (1 - dx / 110) * 0.45;
          }
        }

        for (let g = 0; g < s.length; g++) {
          const gy = s.y - g * stepY;
          if (gy < -s.fontSize || gy > height + s.fontSize) continue;

          const falloff = Math.pow(1 - g / s.length, 1.45);
          const alpha = Math.min(1, falloff * s.opacity + (g === 0 ? pointerBoost : pointerBoost * 0.4));
          if (alpha <= 0.02) continue;

          if (g === 0) {
            if (glow && depthT >= 0.45) {
              ctx.shadowColor = `rgba(${primaryRgb.r}, ${primaryRgb.g}, ${primaryRgb.b}, 0.85)`;
              ctx.shadowBlur = 8 + depthT * 8;
            } else {
              ctx.shadowBlur = 0;
            }
            ctx.fillStyle = `rgba(${headRgb.r}, ${headRgb.g}, ${headRgb.b}, ${Math.min(1, alpha * 1.25)})`;
          } else {
            ctx.shadowBlur = 0;
            ctx.fillStyle = `rgba(${baseRgb.r}, ${baseRgb.g}, ${baseRgb.b}, ${alpha})`;
          }

          ctx.fillText(s.glyphs[g], s.x, gy);
        }
      }
      ctx.shadowBlur = 0;
    };

    if (reducedMotion) {
      drawFrame(0);
    } else {
      const tick = (now: number) => {
        const dt = Math.min(0.05, (now - lastTime) / 1000);
        lastTime = now;
        drawFrame(dt);
        rafId = requestAnimationFrame(tick);
      };
      rafId = requestAnimationFrame(tick);
    }

    return () => {
      cancelAnimationFrame(rafId);
      ro?.disconnect();
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', onPointerMove);
    };
  }, [color, headColor, secondaryColor, fontSize, speed, density, layers, charset, glow]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      style={{ opacity }}
      className={`pointer-events-none absolute inset-0 h-full w-full ${className}`}
    />
  );
}

export default TerminalRain;
