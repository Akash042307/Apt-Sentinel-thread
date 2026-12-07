import { useEffect, useRef } from 'react';

interface CyberCircuitCanvasProps {
  className?: string;
  accentColor?: string;
  secondaryColor?: string;
  opacity?: number;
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

interface TraceRay {
  x: number;
  y: number;
  dx: number;
  dy: number;
  stepsRemaining: number;
  speed: number;
  trail: Array<{ x: number; y: number }>;
  hue: 'primary' | 'secondary';
}

interface JunctionFlash {
  x: number;
  y: number;
  life: number;
  maxLife: number;
}

interface ScanBox {
  gx: number;
  gy: number;
  targetGx: number;
  targetGy: number;
  lockTimer: number;
  label: string;
}

export function CyberCircuitCanvas({
  className = '',
  accentColor = '#04BF55',
  secondaryColor = '#059644',
  opacity,
}: CyberCircuitCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const accentRgb = hexToRgb(accentColor);
    const secondaryRgb = hexToRgb(secondaryColor);
    const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
    const GRID = 44;
    let width = 1;
    let height = 1;
    let cols = 1;
    let rows = 1;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      const parent = canvas.parentElement;
      const rect = parent?.getBoundingClientRect();
      width = Math.max(1, rect?.width || window.innerWidth);
      height = Math.max(1, rect?.height || window.innerHeight);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      cols = Math.max(4, Math.floor(width / GRID));
      rows = Math.max(4, Math.floor(height / GRID));
    };
    resize();

    const pointer = { x: -9999, y: -9999, inside: false, pulse: 0 };

    const spawnRay = (): TraceRay => {
      const horizontal = Math.random() > 0.5;
      const dir = Math.random() > 0.5 ? 1 : -1;
      const gx = Math.floor(Math.random() * cols) * GRID;
      const gy = Math.floor(Math.random() * rows) * GRID;
      return {
        x: gx,
        y: gy,
        dx: horizontal ? dir : 0,
        dy: horizontal ? 0 : dir,
        stepsRemaining: 2 + Math.floor(Math.random() * 5),
        speed: 1.5 + Math.random() * 1.4,
        trail: [{ x: gx, y: gy }],
        hue: Math.random() > 0.3 ? 'primary' : 'secondary',
      };
    };

    const rays: TraceRay[] = Array.from({ length: 14 }, spawnRay);
    const flashes: JunctionFlash[] = [];
    const scanBoxes: ScanBox[] = Array.from({ length: 3 }, (_, idx) => {
      const gx = Math.max(1, Math.floor(((idx + 1) / 4) * cols));
      const gy = Math.max(1, Math.floor(((idx + 1) / 4) * rows));
      return {
        gx,
        gy,
        targetGx: gx,
        targetGy: gy,
        lockTimer: 1.8 + idx * 1.1,
        label: `NODE ${String(gx).padStart(2, '0')}:${String(gy).padStart(2, '0')}`,
      };
    });

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.inside =
        pointer.x >= 0 && pointer.y >= 0 && pointer.x <= rect.width && pointer.y <= rect.height;
      if (pointer.inside) {
        pointer.pulse = 1;
      }
    };

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    let rafId = 0;
    let lastTime = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.05, (now - lastTime) / 1000);
      lastTime = now;

      pointer.pulse = Math.max(0, pointer.pulse - dt * 1.2);

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      // 1. Dot matrix grid + pointer-driven pulse illumination
      for (let gx = 0; gx <= cols; gx++) {
        const px = gx * GRID;
        for (let gy = 0; gy <= rows; gy++) {
          const py = gy * GRID;
          let prox = 0;
          if (pointer.inside) {
            const dist = Math.hypot(px - pointer.x, py - pointer.y);
            if (dist < 145) {
              prox = Math.pow(1 - dist / 145, 2);
            }
          }
          ctx.fillStyle = prox > 0.08 ? accentColor : `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 0.22)`;
          ctx.globalAlpha = prox > 0.08 ? 0.28 + prox * 0.72 : 0.45;
          ctx.beginPath();
          ctx.arc(px, py, prox > 0.08 ? 1.4 + prox * 1.8 : 1.05, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      ctx.globalAlpha = 1;

      if (!reducedMotion) {
        // 2. Orthogonal 90-degree circuit trace light rays
        for (let i = 0; i < rays.length; i++) {
          const ray = rays[i];
          const prevX = ray.x;
          const prevY = ray.y;
          const move = ray.speed * 60 * dt;
          ray.x += ray.dx * move;
          ray.y += ray.dy * move;

          // Check grid junction crossing for 90-degree turns
          const crossedGridX = ray.dx !== 0 && Math.floor(prevX / GRID) !== Math.floor(ray.x / GRID);
          const crossedGridY = ray.dy !== 0 && Math.floor(prevY / GRID) !== Math.floor(ray.y / GRID);

          if (crossedGridX || crossedGridY) {
            const snapX = Math.round(ray.x / GRID) * GRID;
            const snapY = Math.round(ray.y / GRID) * GRID;
            ray.x = snapX;
            ray.y = snapY;
            ray.stepsRemaining -= 1;

            if (ray.stepsRemaining <= 0) {
              // 90-degree orthogonal turn
              const sign = Math.random() > 0.5 ? 1 : -1;
              if (ray.dx !== 0) {
                ray.dx = 0;
                ray.dy = sign;
              } else {
                ray.dx = sign;
                ray.dy = 0;
              }
              ray.stepsRemaining = 2 + Math.floor(Math.random() * 4);
              flashes.push({ x: snapX, y: snapY, life: 0, maxLife: 0.45 });
            }
          }

          ray.trail.push({ x: ray.x, y: ray.y });
          if (ray.trail.length > 26) ray.trail.shift();

          if (ray.x < -GRID || ray.x > width + GRID || ray.y < -GRID || ray.y > height + GRID) {
            rays[i] = spawnRay();
            continue;
          }

          // Render trace tail
          if (ray.trail.length > 1) {
            for (let k = 1; k < ray.trail.length; k++) {
              const alpha = (k / ray.trail.length) * 0.65;
              ctx.strokeStyle =
                ray.hue === 'primary'
                  ? `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${alpha})`
                  : `rgba(${secondaryRgb.r}, ${secondaryRgb.g}, ${secondaryRgb.b}, ${alpha * 0.85})`;
              ctx.lineWidth = k === ray.trail.length - 1 ? 1.8 : 1.1;
              ctx.beginPath();
              ctx.moveTo(ray.trail[k - 1].x, ray.trail[k - 1].y);
              ctx.lineTo(ray.trail[k].x, ray.trail[k].y);
              ctx.stroke();
            }
          }

          // Head glow
          ctx.fillStyle = ray.hue === 'primary' ? accentColor : secondaryColor;
          ctx.beginPath();
          ctx.arc(ray.x, ray.y, 2.2, 0, Math.PI * 2);
          ctx.fill();
        }

        // 3. Junction node flashes
        for (let f = flashes.length - 1; f >= 0; f--) {
          const fl = flashes[f];
          fl.life += dt;
          if (fl.life >= fl.maxLife) {
            flashes.splice(f, 1);
            continue;
          }
          const p = fl.life / fl.maxLife;
          const alpha = (1 - p) * 0.75;
          ctx.strokeStyle = `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${alpha})`;
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.arc(fl.x, fl.y, 3 + p * 12, 0, Math.PI * 2);
          ctx.stroke();
        }

        // 4. Animated scanning coordinate bounding boxes locking onto grid nodes
        for (let b = 0; b < scanBoxes.length; b++) {
          const box = scanBoxes[b];
          box.lockTimer -= dt;
          if (box.lockTimer <= 0) {
            box.targetGx = 1 + Math.floor(Math.random() * Math.max(1, cols - 2));
            box.targetGy = 1 + Math.floor(Math.random() * Math.max(1, rows - 2));
            box.lockTimer = 2.4 + Math.random() * 2.2;
            box.label = `${String(box.targetGx * GRID).padStart(3, '0')},${String(box.targetGy * GRID).padStart(3, '0')}`;
          }
          box.gx += (box.targetGx - box.gx) * Math.min(1, dt * 4.5);
          box.gy += (box.targetGy - box.gy) * Math.min(1, dt * 4.5);

          const cx = box.gx * GRID;
          const cy = box.gy * GRID;
          const distToTarget = Math.hypot(box.targetGx - box.gx, box.targetGy - box.gy);
          const locked = distToTarget < 0.08;
          const half = locked ? 15 : 21;
          const arm = 6;

          ctx.strokeStyle = locked
            ? `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 0.75)`
            : `rgba(${secondaryRgb.r}, ${secondaryRgb.g}, ${secondaryRgb.b}, 0.35)`;
          ctx.lineWidth = 1.2;

          // 4 corner brackets
          ctx.beginPath();
          // Top-left
          ctx.moveTo(cx - half, cy - half + arm);
          ctx.lineTo(cx - half, cy - half);
          ctx.lineTo(cx - half + arm, cy - half);
          // Top-right
          ctx.moveTo(cx + half - arm, cy - half);
          ctx.lineTo(cx + half, cy - half);
          ctx.lineTo(cx + half, cy - half + arm);
          // Bottom-right
          ctx.moveTo(cx + half, cy + half - arm);
          ctx.lineTo(cx + half, cy + half);
          ctx.lineTo(cx + half - arm, cy + half);
          // Bottom-left
          ctx.moveTo(cx - half + arm, cy + half);
          ctx.lineTo(cx - half, cy + half);
          ctx.lineTo(cx - half, cy + half - arm);
          ctx.stroke();

          ctx.font = '10px "JetBrains Mono", ui-monospace, monospace';
          ctx.fillStyle = locked
            ? `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, 0.85)`
            : `rgba(${secondaryRgb.r}, ${secondaryRgb.g}, ${secondaryRgb.b}, 0.5)`;
          ctx.fillText(box.label, cx - half, cy - half - 4);
        }
      }

      // 5. Pointer pulse ring
      if (pointer.inside && pointer.pulse > 0.02) {
        ctx.strokeStyle = `rgba(${accentRgb.r}, ${accentRgb.g}, ${accentRgb.b}, ${pointer.pulse * 0.45})`;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(pointer.x, pointer.y, 18 + (1 - pointer.pulse) * 28, 0, Math.PI * 2);
        ctx.stroke();
      }

      if (!reducedMotion) {
        rafId = requestAnimationFrame(tick);
      }
    };

    if (reducedMotion) {
      tick(performance.now());
    } else {
      rafId = requestAnimationFrame(tick);
    }

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', onPointerMove);
    };
  }, [accentColor, secondaryColor]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      style={opacity !== undefined ? { opacity } : undefined}
      className={`pointer-events-none absolute inset-0 z-0 ${className}`}
    />
  );
}

export default CyberCircuitCanvas;
