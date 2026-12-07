/**
 * Web Audio API alert sound & critical siren controller for APT Sentinel.
 * Browser autoplay policy requires an explicit user click ("Arm Alert Audio / Siren") once per session.
 */

let sharedCtx: AudioContext | null = null;
let sirenTimerId: number | null = null;

function ensureAudioCtx(): AudioContext | null {
  if (typeof window === 'undefined') return null;
  const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!Ctx) return null;
  if (!sharedCtx) {
    sharedCtx = new Ctx();
  }
  if (sharedCtx.state === 'suspended') {
    void sharedCtx.resume();
  }
  return sharedCtx;
}

export function armAlertAudio(): boolean {
  const ctx = ensureAudioCtx();
  if (!ctx) return false;
  try {
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.value = 660;
    gain.gain.setValueAtTime(0.001, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.06, ctx.currentTime + 0.04);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.14);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.15);
    return true;
  } catch {
    return false;
  }
}

export function playThreatAlertTone(severity: 'high' | 'critical'): void {
  const ctx = ensureAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const pulses = severity === 'critical' ? [920, 620, 960, 620] : [740, 880];
    pulses.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = severity === 'critical' ? 'sawtooth' : 'triangle';
      osc.frequency.setValueAtTime(freq, now + idx * 0.16);
      gain.gain.setValueAtTime(0.001, now + idx * 0.16);
      gain.gain.exponentialRampToValueAtTime(severity === 'critical' ? 0.11 : 0.08, now + idx * 0.16 + 0.03);
      gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.16 + 0.14);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + idx * 0.16);
      osc.stop(now + idx * 0.16 + 0.15);
    });
  } catch {
    // ignore audio hardware errors
  }
}

export function startCriticalSiren(): void {
  if (typeof window === 'undefined' || sirenTimerId !== null) return;
  playThreatAlertTone('critical');
  sirenTimerId = window.setInterval(() => {
    playThreatAlertTone('critical');
  }, 1500);
}

export function stopCriticalSiren(): void {
  if (typeof window === 'undefined') return;
  if (sirenTimerId !== null) {
    window.clearInterval(sirenTimerId);
    sirenTimerId = null;
  }
}
