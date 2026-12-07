import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from 'react';

interface WebGLShaderButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  children: ReactNode;
  accentHex?: string;
  variant?: 'primary' | 'secondary' | 'danger';
  radius?: number;
}

const VERT_SRC = `#version 300 es
in vec2 a_pos;
out vec2 v_uv;
void main() {
  v_uv = a_pos * 0.5 + 0.5;
  gl_Position = vec4(a_pos, 0.0, 1.0);
}`;

const FRAG_SRC = `#version 300 es
precision highp float;
in vec2 v_uv;
out vec4 outColor;

uniform vec2 u_res;
uniform float u_time;
uniform vec2 u_mouse;
uniform float u_hover;
uniform float u_press;
uniform vec3 u_baseColor;
uniform float u_radius;

float sdRoundBox(vec2 p, vec2 b, float r) {
  vec2 q = abs(p) - b + r;
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

void main() {
  vec2 px = (v_uv - 0.5) * u_res;
  vec2 halfSize = u_res * 0.5 - vec2(1.5);
  float radius = min(u_radius, min(halfSize.x, halfSize.y));
  float dist = sdRoundBox(px, halfSize, radius);

  // Inside vs boundary mask
  float borderBand = exp(-abs(dist) * 0.72);
  float insideMask = smoothstep(1.2, -0.8, dist);

  // Automatic continuous glowing light sweep angle + cursor angle lobe
  float angle = atan(px.y, px.x);
  float autoAngle = mod(u_time * 1.45, 6.2831853) - 3.1415926;
  float autoDiff = atan(sin(angle - autoAngle), cos(angle - autoAngle));
  float autoLobe = pow(max(0.0, cos(autoDiff)), 5.0);

  vec2 mPx = (u_mouse - 0.5) * u_res;
  float mAngle = atan(mPx.y, mPx.x);
  float mDiff = atan(sin(angle - mAngle), cos(angle - mAngle));
  float cursorProx = exp(-length(px - mPx) / max(45.0, u_res.x * 0.35));
  float cursorLobe = pow(max(0.0, cos(mDiff)), 4.0) * (0.45 + 0.55 * cursorProx) * u_hover;

  float specular = clamp(autoLobe * 0.75 + cursorLobe * 1.15 + u_press * 0.35, 0.0, 1.35);

  // Subtle horizontal interior glassmorphic sweep
  float sweepX = fract(u_time * 0.28) * 1.8 - 0.4;
  float sweepBand = exp(-pow((v_uv.x - sweepX) * 6.0, 2.0)) * 0.18;

  vec3 baseCol = u_baseColor;
  vec3 hotCol = vec3(0.016, 0.749, 0.333); // #04BF55 Proxima Emerald specular
  vec3 rimWhite = vec3(0.922, 0.961, 0.933);

  vec3 interior = mix(baseCol * 0.85, baseCol * 1.05, u_hover * 0.65 + sweepBand);
  interior += hotCol * (cursorProx * u_hover * 0.20 + sweepBand * 0.28);

  vec3 borderCol = mix(baseCol * 1.25, hotCol, clamp(specular * 0.78, 0.0, 1.0));
  borderCol = mix(borderCol, rimWhite, smoothstep(0.7, 1.25, specular) * 0.45);

  vec3 col = mix(interior, borderCol, clamp(borderBand * 0.85, 0.0, 1.0));
  float alpha = insideMask * (0.95 + borderBand * 0.05);
  outColor = vec4(col, alpha);
} `;

const VARIANT_RGB: Record<'primary' | 'secondary' | 'danger', [number, number, number]> = {
  primary: [0.024, 0.310, 0.149],   // Rich Emerald-Pine glass primary with bright #04BF55 rim
  secondary: [0.035, 0.094, 0.059], // #09180F Deep Pine Card
  danger: [0.180, 0.039, 0.039],    // Deep Alert Crimson
};

export function WebGLShaderButton({
  children,
  className = '',
  disabled,
  onClick,
  type = 'button',
  variant = 'primary',
  radius = 8,
  ...rest
}: WebGLShaderButtonProps) {
  const btnRef = useRef<HTMLButtonElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [pressed, setPressed] = useState(false);
  const [webglReady, setWebglReady] = useState(true);
  const variantRef = useRef(variant);
  const radiusRef = useRef(radius);
  variantRef.current = variant;
  radiusRef.current = radius;

  useEffect(() => {
    const canvas = canvasRef.current;
    const btn = btnRef.current;
    if (!canvas || !btn) return;

    const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, premultipliedAlpha: false });
    if (!gl) {
      setWebglReady(false);
      return;
    }

    const compile = (shaderType: number, src: string) => {
      const sh = gl.createShader(shaderType);
      if (!sh) return null;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
        gl.deleteShader(sh);
        return null;
      }
      return sh;
    };

    const vs = compile(gl.VERTEX_SHADER, VERT_SRC);
    const fs = compile(gl.FRAGMENT_SHADER, FRAG_SRC);
    if (!vs || !fs) {
      setWebglReady(false);
      return;
    }

    const prog = gl.createProgram();
    if (!prog) {
      setWebglReady(false);
      return;
    }
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
      setWebglReady(false);
      return;
    }

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);

    const locPos = gl.getAttribLocation(prog, 'a_pos');
    const locRes = gl.getUniformLocation(prog, 'u_res');
    const locTime = gl.getUniformLocation(prog, 'u_time');
    const locMouse = gl.getUniformLocation(prog, 'u_mouse');
    const locHover = gl.getUniformLocation(prog, 'u_hover');
    const locPress = gl.getUniformLocation(prog, 'u_press');
    const locBaseColor = gl.getUniformLocation(prog, 'u_baseColor');
    const locRadius = gl.getUniformLocation(prog, 'u_radius');

    const state = { mx: 0.5, my: 0.5, hover: 0, targetHover: 0, press: 0, targetPress: 0 };

    const syncSize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(btn.clientWidth * dpr));
      const h = Math.max(1, Math.round(btn.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
    };
    syncSize();

    const onMove = (e: PointerEvent) => {
      const rect = btn.getBoundingClientRect();
      state.mx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
      state.my = Math.max(0, Math.min(1, 1 - (e.clientY - rect.top) / Math.max(1, rect.height)));
      state.targetHover = 1;
    };
    const onLeave = () => {
      state.targetHover = 0;
      state.targetPress = 0;
    };
    const onDown = () => {
      state.targetPress = 1;
    };
    const onUp = () => {
      state.targetPress = 0;
    };

    btn.addEventListener('pointermove', onMove);
    btn.addEventListener('pointerleave', onLeave);
    btn.addEventListener('pointerdown', onDown);
    window.addEventListener('pointerup', onUp);
    const ro = new ResizeObserver(syncSize);
    ro.observe(btn);

    let rafId = 0;
    const render = (now: number) => {
      syncSize();
      state.hover += (state.targetHover - state.hover) * 0.14;
      state.press += (state.targetPress - state.press) * 0.25;

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rgb = VARIANT_RGB[variantRef.current] ?? VARIANT_RGB.primary;

      gl.viewport(0, 0, canvas.width, canvas.height);
      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

      gl.useProgram(prog);
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.enableVertexAttribArray(locPos);
      gl.vertexAttribPointer(locPos, 2, gl.FLOAT, false, 0, 0);

      gl.uniform2f(locRes, canvas.width, canvas.height);
      gl.uniform1f(locTime, now * 0.001);
      gl.uniform2f(locMouse, state.mx, state.my);
      gl.uniform1f(locHover, state.hover);
      gl.uniform1f(locPress, state.press);
      gl.uniform3f(locBaseColor, rgb[0], rgb[1], rgb[2]);
      gl.uniform1f(locRadius, radiusRef.current * dpr);

      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      rafId = requestAnimationFrame(render);
    };
    rafId = requestAnimationFrame(render);

    return () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
      btn.removeEventListener('pointermove', onMove);
      btn.removeEventListener('pointerleave', onLeave);
      btn.removeEventListener('pointerdown', onDown);
      window.removeEventListener('pointerup', onUp);
      gl.deleteBuffer(buf);
      gl.deleteProgram(prog);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
    };
  }, []);

  const borderStyle =
    variant === 'secondary'
      ? 'border-[#04BF55]/35 hover:border-[#12DB69]/80'
      : variant === 'danger'
        ? 'border-[#FF5252]/50 hover:border-[#FF5252]'
        : 'border-[#04BF55]/60 hover:border-[#12DB69]';

  const fallbackBg =
    variant === 'secondary'
      ? 'bg-[#09180F]'
      : variant === 'danger'
        ? 'bg-[#2E0A0A]'
        : 'bg-[#064F26]';

  return (
    <button
      ref={btnRef}
      type={type}
      disabled={disabled}
      onClick={onClick}
      onPointerDown={() => setPressed(true)}
      onPointerUp={() => setPressed(false)}
      onPointerLeave={() => setPressed(false)}
      style={{ borderRadius: `${radius}px` }}
      className={`relative overflow-hidden backdrop-blur-md border ${borderStyle} text-[#FFFFFF] font-semibold transition-transform duration-150 ease-[cubic-bezier(0.22,1,0.36,1)] shadow-[0_6px_18px_rgba(4,191,85,0.16)] hover:shadow-[0_10px_24px_rgba(4,191,85,0.30)] disabled:opacity-50 ${
        pressed ? 'scale-[0.97] translate-y-[1px]' : 'hover:-translate-y-[1px]'
      } ${!webglReady ? fallbackBg : 'bg-[#064F26]'} ${className}`}
      {...rest}
    >
      {webglReady && (
        <canvas
          ref={canvasRef}
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 w-full h-full"
        />
      )}
      <span className="relative z-10 inline-flex items-center justify-center gap-2 w-full">
        {children}
      </span>
    </button>
  );
}

export default WebGLShaderButton;
