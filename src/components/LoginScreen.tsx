import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  KeyRound,
  Loader2,
  Mail,
  Network,
  Phone,
  Plug,
  ShieldCheck,
  Smartphone,
  User,
} from 'lucide-react';
import type { ConfirmationResult, RecaptchaVerifier } from 'firebase/auth';
import { createPhoneRecaptcha, formatFirebaseAuthError } from '../lib/firebaseAuth.ts';
import { FIREBASE_CONFIG } from '../lib/firebase.ts';
import { TechText } from './TechText.tsx';
import MagicBento, {
  BentoAnalyticsVisual,
  BentoAutomationVisual,
  BentoCollaborationVisual,
  BentoDashboardVisual,
  BentoIntegrationVisual,
  BentoSecurityVisual,
  type MagicBentoItem,
} from './MagicBento.tsx';
import { SphericalConstellation } from './SphericalConstellation.tsx';
import { CyberCircuitCanvas } from './CyberCircuitCanvas.tsx';

interface LoginScreenProps {
  onLogin: (credentials: { email: string; password: string }) => Promise<void>;
  onRegister: (payload: {
    username: string;
    email: string;
    full_name: string;
    password: string;
  }) => Promise<void>;
  onGoogleSignIn: () => Promise<void>;
  onSendPhoneOtp: (phoneNumber: string, verifier: RecaptchaVerifier) => Promise<ConfirmationResult>;
  onVerifyPhoneOtp: (confirmation: ConfirmationResult, otpCode: string) => Promise<void>;
  onOpenPairDevice?: () => void;
  authLoading: boolean;
  error: string | null;
  onClearFeedback: () => void;
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const FOCUS_HIGHLIGHTS: Record<string, { title: string; summary: string }> = {
  telemetry: {
    title: 'Real-Time Python Sensor, Suricata & Zeek Ingestion',
    summary:
      'Streams live endpoint process execution, Suricata EVE network signatures, and Zeek conn/dns/http logs through a unified WebSocket, Cloud Firestore, and REST ingestion pipeline.',
  },
  ml: {
    title: 'Python Security Detection, Isolation Forest & Random Forest Engine',
    summary:
      'Evaluates brute-force, suspicious logins, unauthorized access, port scanning, and suspicious file activity alongside calibrated ML anomaly scoring.',
  },
  apt: {
    title: '11-Stage MITRE ATT&CK Correlation & Dossiers',
    summary:
      'Links cross-source signals across Initial Access, Execution, Lateral Movement, Command & Control, and Exfiltration into unified investigation timelines.',
  },
  rbac: {
    title: 'Firebase Auth, Cloud Firestore & Governed Containment',
    summary:
      'Secures operator access with Firebase Email/Password, Google Sign-In, Phone OTP, Cloud Firestore rules, and role-scoped SOC governance.',
  },
};

export function LoginScreen({
  onLogin,
  onRegister,
  onGoogleSignIn,
  onSendPhoneOtp,
  onVerifyPhoneOtp,
  onOpenPairDevice,
  authLoading,
  error,
  onClearFeedback,
}: LoginScreenProps) {
  const [selectedFocus, setSelectedFocus] = useState<keyof typeof FOCUS_HIGHLIGHTS | null>(null);
  const [guardrails, setGuardrails] = useState({ rbac: true, audit: true });

  const [mode, setMode] = useState<'login' | 'register' | 'phone'>('login');
  const [displayName, setDisplayName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');

  // Phone Auth state
  const [phoneNumber, setPhoneNumber] = useState('+91');
  const [otpCode, setOtpCode] = useState('');
  const [confirmationResult, setConfirmationResult] = useState<ConfirmationResult | null>(null);
  const [phoneBusy, setPhoneBusy] = useState(false);
  const [phoneInfo, setPhoneInfo] = useState<string | null>(null);
  const recaptchaRef = useRef<RecaptchaVerifier | null>(null);

  const [validationError, setValidationError] = useState<string | null>(null);

  const activeError = validationError || error;
  const isBusy = authLoading || phoneBusy;

  useEffect(() => {
    return () => {
      try {
        recaptchaRef.current?.clear();
      } catch {
        // ignore cleanup error
      }
      recaptchaRef.current = null;
    };
  }, []);

  const resetFeedback = () => {
    setValidationError(null);
    setPhoneInfo(null);
    onClearFeedback();
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    resetFeedback();

    if (mode === 'phone') {
      if (!confirmationResult) {
        await handleSendOtp();
      } else {
        await handleVerifyOtp();
      }
      return;
    }

    const cleanEmail = email.trim();
    if (!cleanEmail) {
      setValidationError('Please enter your email address.');
      return;
    }
    if (!password) {
      setValidationError('Please enter your password.');
      return;
    }

    if (mode === 'login') {
      await onLogin({ email: cleanEmail, password });
      return;
    }

    const cleanName = displayName.trim();
    const cleanUsername = username.trim() || cleanEmail.split('@')[0].replace(/[^a-zA-Z0-9._-]/g, '_');
    if (cleanName.length < 2) {
      setValidationError('Please enter your full name (at least 2 characters).');
      return;
    }
    if (!EMAIL_REGEX.test(cleanEmail)) {
      setValidationError('Please enter a valid email address for registration.');
      return;
    }
    if (password.length < 8) {
      setValidationError('Password must be at least 8 characters.');
      return;
    }
    await onRegister({
      username: cleanUsername,
      email: cleanEmail,
      full_name: cleanName,
      password,
    });
  };

  const handleSendOtp = async () => {
    resetFeedback();
    if (!phoneNumber.trim() || phoneNumber.trim().length < 8) {
      setValidationError('Enter a valid phone number with country code (e.g. +919876543210).');
      return;
    }
    setPhoneBusy(true);
    try {
      if (recaptchaRef.current) {
        try {
          recaptchaRef.current.clear();
        } catch {
          // ignore
        }
        recaptchaRef.current = null;
      }
      const verifier = createPhoneRecaptcha('firebase-recaptcha-container');
      recaptchaRef.current = verifier;
      const result = await onSendPhoneOtp(phoneNumber, verifier);
      setConfirmationResult(result);
      setPhoneInfo('SMS OTP sent. Enter the 6-digit verification code below.');
    } catch (err) {
      setValidationError(formatFirebaseAuthError(err));
    } finally {
      setPhoneBusy(false);
    }
  };

  const handleVerifyOtp = async () => {
    resetFeedback();
    if (!confirmationResult) {
      setValidationError('Please request an SMS OTP code first.');
      return;
    }
    setPhoneBusy(true);
    try {
      await onVerifyPhoneOtp(confirmationResult, otpCode);
    } catch (err) {
      setValidationError(formatFirebaseAuthError(err));
    } finally {
      setPhoneBusy(false);
    }
  };

  const landingBentoItems: MagicBentoItem[] = [
    {
      id: 'landing-telemetry',
      icon: <Activity className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'Telemetry',
      title: 'Live Telemetry',
      description: 'Cloud Firestore, Python, Suricata & Zeek',
      visual: (
        <BentoAnalyticsVisual
          valueLabel="24/7"
          noteLabel="Realtime"
          series={[18, 24, 21, 32, 29, 44, 41, 56]}
        />
      ),
      onClick: () => setSelectedFocus('telemetry'),
    },
    {
      id: 'landing-fleet',
      icon: <Cpu className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'Endpoint Fleet',
      title: 'Host Posture & Health',
      description: 'Linux, Windows & macOS agent telemetry',
      visual: (
        <BentoDashboardVisual
          valueLabel="98%"
          noteLabel="Active Sensors"
          bars={[76, 84, 81, 92, 89, 98, 95]}
        />
      ),
      onClick: () => setSelectedFocus('telemetry'),
    },
    {
      id: 'landing-apt',
      icon: <Network className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'APT Investigation',
      title: '11-Stage MITRE ATT&CK Correlation',
      description:
        'Unified intrusion timelines linking Initial Access, Execution, Lateral Movement & Exfiltration.',
      visual: (
        <BentoCollaborationVisual
          docTitle="APT Kill-Chain Investigation"
          primaryUser="SOC Analyst"
          secondaryUser="IR Lead"
        />
      ),
      colSpan: 2,
      rowSpan: 2,
      onClick: () => setSelectedFocus('apt'),
    },
    {
      id: 'landing-ml',
      icon: <Cpu className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'Python ML Engine',
      title: 'Automated AI & Rule Pipeline',
      description:
        'Normalization, Isolation Forest anomaly detection & Random Forest threat classification.',
      visual: (
        <BentoAutomationVisual
          triggerName="Firebase · Python · Zeek"
          triggerMeta="python-engine-v2"
          steps={[
            { label: 'Collect Logs', time: '0.2s' },
            { label: 'Normalize', time: '0.3s' },
            { label: 'ML Score', time: '0.8s' },
            { label: 'Firestore Sync', time: '0.4s' },
          ]}
        />
      ),
      colSpan: 2,
      rowSpan: 2,
      onClick: () => setSelectedFocus('ml'),
    },
    {
      id: 'landing-hub',
      icon: <Plug className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'Integrations',
      title: 'Firebase & Tool Mesh',
      description: 'Firebase Auth, Firestore, Suricata, Zeek & Wazuh',
      visual: <BentoIntegrationVisual secOps={true} />,
      onClick: () => setSelectedFocus('ml'),
    },
    {
      id: 'landing-security',
      icon: <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />,
      label: 'Governance',
      title: 'RBAC & Firestore Rules',
      description: 'Firebase Auth + Audit Trail',
      visual: (
        <BentoSecurityVisual
          settings={[
            { id: 'rbac', label: 'Role Guard', enabled: guardrails.rbac, kind: 'key' },
            { id: 'audit', label: 'Audit Trail', enabled: guardrails.audit, kind: 'fingerprint' },
          ]}
          onToggle={(id) =>
            setGuardrails((prev) => ({ ...prev, [id]: !prev[id as keyof typeof prev] }))
          }
        />
      ),
      onClick: () => setSelectedFocus('rbac'),
    },
  ];

  const activeDetail = selectedFocus ? FOCUS_HIGHLIGHTS[selectedFocus] : null;

  return (
    <div
      className="relative min-h-screen overflow-x-hidden bg-[#040B06] text-[#EBF5EE] flex items-center justify-center p-3 sm:p-4 lg:p-6"
      style={{
        backgroundImage:
          'radial-gradient(circle at 20% 20%, rgba(4, 191, 85, 0.12), transparent 55%), radial-gradient(circle at 80% 80%, rgba(5, 150, 68, 0.08), transparent 50%)',
      }}
    >
      {/* 3D Spherical Constellation Background */}
      <SphericalConstellation nodeCount={340} accentColor="#04BF55" secondaryColor="#059644" />

      {/* Main Showcase + Workspace Access Shell */}
      <div className="relative z-10 max-w-6xl w-full border border-[#04BF55]/25 rounded-2xl bg-[#09180F]/95 backdrop-blur-md overflow-hidden shadow-[0_28px_64px_-24px_rgba(0,0,0,0.85),inset_0_1px_0_rgba(255,255,255,0.05)]">
        {/* Animated Logo Hero Header with Preserved Cyber Skull Background */}
        <div
          className="relative overflow-hidden px-5 pt-4 pb-3 sm:px-7 sm:pt-5 sm:pb-4 border-b border-[#04BF55]/25 bg-[#06110A]"
          style={{
            backgroundImage:
              `radial-gradient(circle at 50% 52%, rgba(4, 11, 6, 0.35) 0%, rgba(4, 11, 6, 0.72) 72%, rgba(6, 17, 10, 0.92) 100%), url(${import.meta.env.BASE_URL}assets/aistudio/Download_cyber_hacker_attack_background__skull_vector_for_free_b4a76387.jpg)`,
            backgroundSize: 'cover',
            backgroundPosition: 'center center',
            backgroundRepeat: 'no-repeat',
          }}
        >
          <CyberCircuitCanvas className="opacity-20" accentColor="#04BF55" secondaryColor="#EBF5EE" />

          <div className="relative z-10 flex flex-wrap items-center justify-between gap-3 mb-1.5 min-h-[32px]">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-md bg-[#04BF55] border border-[#12DB69]/60 flex items-center justify-center overflow-hidden shrink-0 shadow-sm shadow-[#04BF55]/30">
                <img
                  src={`${import.meta.env.BASE_URL}assets/aistudio/Spy_agent_hacker_icon_isolated_on_white_background__4ea63ee7.jpg`}
                  alt="APT Sentinel Logo"
                  className="w-6 h-6 object-contain mix-blend-multiply"
                />
              </div>
              <span className="text-xs font-medium tracking-wide uppercase text-[#EBF5EE]/90">
                Security Operations &amp; Threat Investigation Platform
              </span>
            </div>
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#09180F]/90 border border-[#04BF55]/40 text-[11px] font-medium text-[#12DB69]">
              <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />
              <span>Firebase Project: {FIREBASE_CONFIG.projectId}</span>
            </div>
          </div>

          <div className="relative z-10 h-20 sm:h-24 w-full">
            <TechText
              text="APT SENTINEL"
              fontFamily="'Plus Jakarta Sans', sans-serif"
              fontWeight={700}
              fontSize={100}
              letterSpacing={-0.04}
              align="left"
              color="#FFFFFF"
              secondaryColor="#04BF55"
              splitIndex={4}
              accentColor="#04BF55"
              reveal="letter"
              dashLength={4}
              dashGap={2}
              strokeWidth={1.6}
              specks={16}
              selection={true}
              labels={false}
              draggable={true}
              bounce={0.45}
              sweep={true}
              speed={1}
              clickKick={true}
              intro="assemble"
              introDuration={1.8}
              guides={false}
              glow={false}
            />
          </div>
        </div>

        {/* Two-Column Body: Platform Showcase + Direct Operator Access Card */}
        <div className="p-4 sm:p-6 bg-[#040B06]/90 grid grid-cols-1 lg:grid-cols-12 gap-5 lg:gap-6 items-start">
          {/* Left Showcase Column */}
          <div className="lg:col-span-7 space-y-4 order-2 lg:order-1">
            <div className="space-y-1.5">
              <h1 className="text-lg sm:text-xl font-semibold text-[#FFFFFF] leading-snug text-balance">
                Centralized AI-Powered Threat Detection &amp; Incident Response
              </h1>
              <p className="text-xs sm:text-sm text-[#8EB89C] leading-relaxed">
                Secured by Firebase Authentication &amp; Cloud Firestore realtime database alongside
                Windows endpoint telemetry, Suricata, Zeek, and Scikit-learn anomaly detection.
              </p>
            </div>

            {activeDetail && (
              <div className="cyber-tab-enter p-3.5 rounded-lg bg-[#09180F] border border-[#04BF55]/40 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#12DB69]">
                    <CheckCircle2 className="w-3.5 h-3.5 text-[#04BF55]" />
                    {activeDetail.title}
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedFocus(null)}
                    className="text-xs text-[#12DB69] hover:text-[#FFFFFF] font-semibold underline"
                  >
                    Dismiss
                  </button>
                </div>
                <p className="text-xs text-[#EBF5EE]/85 leading-relaxed">{activeDetail.summary}</p>
              </div>
            )}

            <MagicBento
              items={landingBentoItems}
              columns={4}
              rowHeight={164}
              gap={12}
              radius={14}
              theme="dark"
              glowColor="#04BF55"
              textAutoHide={false}
              enableBorderGlow={true}
              enableSpotlight={true}
              spotlightRadius={280}
              enableStars={true}
              particleCount={16}
              enableTilt={true}
              enableMagnetism={true}
              clickEffect={true}
              intro={true}
            />
          </div>

          {/* Right Operator Access Column */}
          <div className="lg:col-span-5 order-1 lg:order-2">
            <div className="rounded-xl bg-[#09180F] border border-[#04BF55]/30 shadow-[0_20px_48px_-20px_rgba(0,0,0,0.75),inset_0_1px_0_rgba(255,255,255,0.05)] p-5 sm:p-6 space-y-4">
              <div className="space-y-1">
                <div className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#12DB69]">
                  <ShieldCheck className="w-3.5 h-3.5 text-[#04BF55]" />
                  <span>Firebase Auth &amp; Cloud Firestore</span>
                </div>
                <h2 className="text-lg font-bold text-[#FFFFFF] tracking-tight">
                  {mode === 'login'
                    ? 'Sign In to APT Sentinel'
                    : mode === 'register'
                      ? 'Register SOC Operator'
                      : 'Phone OTP Sign In'}
                </h2>
                <p className="text-xs text-[#8EB89C] leading-relaxed">
                  {mode === 'login'
                    ? 'Sign in with Email/Password, Google, or Phone OTP to sync with Cloud Firestore.'
                    : mode === 'register'
                      ? 'Create a Firebase Auth operator account with encrypted Cloud Firestore profile sync.'
                      : 'Verify your mobile number via Firebase SMS OTP & reCAPTCHA.'}
                </p>
              </div>

              {/* Auth Mode Switcher: Sign In / Register / Phone OTP */}
              <div className="grid grid-cols-3 gap-1 p-1 rounded-md bg-[#040B06] border border-[#04BF55]/25">
                <button
                  type="button"
                  onClick={() => {
                    setMode('login');
                    resetFeedback();
                  }}
                  className={`py-1.5 text-xs font-semibold rounded transition-colors ${
                    mode === 'login' ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF]'
                  }`}
                >
                  Email Login
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('register');
                    resetFeedback();
                  }}
                  className={`py-1.5 text-xs font-semibold rounded transition-colors ${
                    mode === 'register' ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF]'
                  }`}
                >
                  Register
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode('phone');
                    resetFeedback();
                  }}
                  className={`py-1.5 text-xs font-semibold rounded transition-colors inline-flex items-center justify-center gap-1 ${
                    mode === 'phone' ? 'bg-[#04A84B] text-[#FFFFFF]' : 'text-[#8EB89C] hover:text-[#FFFFFF]'
                  }`}
                >
                  <Smartphone className="w-3 h-3" />
                  <span>Phone OTP</span>
                </button>
              </div>

              {activeError && (
                <div
                  role="alert"
                  className="p-3 rounded-lg bg-[#FF5252]/15 border border-[#FF5252]/45 text-[#FF8A8A] text-xs leading-relaxed flex items-start gap-2"
                >
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{activeError}</span>
                </div>
              )}

              {phoneInfo && (
                <div className="p-3 rounded-lg bg-[#04BF55]/15 border border-[#04BF55]/45 text-[#12DB69] text-xs leading-relaxed flex items-start gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{phoneInfo}</span>
                </div>
              )}

              <form onSubmit={handleSubmit} noValidate className="space-y-3.5">
                {mode === 'phone' ? (
                  <>
                    <div className="space-y-1">
                      <label htmlFor="operator-phone" className="block text-xs font-semibold text-[#EBF5EE]">
                        Mobile Number (with country code)
                      </label>
                      <div className="relative">
                        <Phone className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="operator-phone"
                          type="tel"
                          value={phoneNumber}
                          onChange={(e) => setPhoneNumber(e.target.value)}
                          placeholder="+919876543210"
                          disabled={isBusy || Boolean(confirmationResult)}
                          className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs text-[#FFFFFF] placeholder-[#8EB89C]/60"
                        />
                      </div>
                    </div>

                    {confirmationResult && (
                      <div className="space-y-1">
                        <label htmlFor="operator-otp" className="block text-xs font-semibold text-[#EBF5EE]">
                          6-Digit SMS Verification Code
                        </label>
                        <div className="relative">
                          <KeyRound className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                          <input
                            id="operator-otp"
                            type="text"
                            inputMode="numeric"
                            maxLength={6}
                            value={otpCode}
                            onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                            placeholder="123456"
                            disabled={isBusy}
                            className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs tracking-widest text-[#FFFFFF] placeholder-[#8EB89C]/60"
                          />
                        </div>
                      </div>
                    )}

                    <button
                      type="submit"
                      disabled={isBusy}
                      className="cyber-gradient-btn cyber-btn-tactile w-full py-2.5 px-4 rounded-md text-xs font-bold text-[#FFFFFF] transition-colors flex items-center justify-center gap-2 shadow-sm disabled:opacity-60"
                    >
                      {isBusy ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Smartphone className="w-4 h-4" />
                      )}
                      <span>
                        {isBusy
                          ? confirmationResult
                            ? 'Verifying OTP...'
                            : 'Sending SMS...'
                          : confirmationResult
                            ? 'Verify OTP & Launch Console'
                            : 'Send SMS Verification Code'}
                      </span>
                    </button>

                    {confirmationResult && (
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => {
                          setConfirmationResult(null);
                          setOtpCode('');
                          setPhoneInfo(null);
                        }}
                        className="w-full py-1.5 text-[11px] font-semibold text-[#12DB69] hover:text-[#FFFFFF] underline"
                      >
                        Change phone number or resend OTP
                      </button>
                    )}
                  </>
                ) : (
                  <>
                    {mode === 'register' && (
                      <>
                        <div className="space-y-1">
                          <label htmlFor="operator-fullname" className="block text-xs font-semibold text-[#EBF5EE]">
                            Full Name
                          </label>
                          <div className="relative">
                            <User className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                            <input
                              id="operator-fullname"
                              type="text"
                              value={displayName}
                              onChange={(e) => setDisplayName(e.target.value)}
                              placeholder="Alex Rivera"
                              disabled={isBusy}
                              className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs text-[#FFFFFF] placeholder-[#8EB89C]/60"
                            />
                          </div>
                        </div>

                        <div className="space-y-1">
                          <label htmlFor="operator-username" className="block text-xs font-semibold text-[#EBF5EE]">
                            SOC Handle (Optional)
                          </label>
                          <div className="relative">
                            <User className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                            <input
                              id="operator-username"
                              type="text"
                              value={username}
                              onChange={(e) => setUsername(e.target.value)}
                              placeholder="soc_analyst"
                              disabled={isBusy}
                              className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs text-[#FFFFFF] placeholder-[#8EB89C]/60"
                            />
                          </div>
                        </div>
                      </>
                    )}

                    <div className="space-y-1">
                      <label htmlFor="operator-email" className="block text-xs font-semibold text-[#EBF5EE]">
                        Email Address
                      </label>
                      <div className="relative">
                        <Mail className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="operator-email"
                          type="email"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          placeholder="analyst@aptsentinel.com"
                          disabled={isBusy}
                          className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs text-[#FFFFFF] placeholder-[#8EB89C]/60"
                        />
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label htmlFor="operator-password" className="block text-xs font-semibold text-[#EBF5EE]">
                        Password
                      </label>
                      <div className="relative">
                        <KeyRound className="w-3.5 h-3.5 text-[#8EB89C] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                        <input
                          id="operator-password"
                          type="password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter password'}
                          disabled={isBusy}
                          className="w-full pl-9 pr-3 py-2 rounded-md bg-[#0D2215] border border-[#04BF55]/25 focus:border-[#04BF55] focus:outline-none text-xs text-[#FFFFFF] placeholder-[#8EB89C]/60"
                        />
                      </div>
                    </div>

                    <button
                      type="submit"
                      disabled={isBusy}
                      className="cyber-gradient-btn cyber-btn-tactile w-full py-2.5 px-4 rounded-md text-xs font-bold text-[#FFFFFF] transition-colors flex items-center justify-center gap-2 shadow-sm disabled:opacity-60"
                    >
                      {isBusy ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <ArrowRight className="w-4 h-4" />
                      )}
                      <span>
                        {isBusy
                          ? 'Authenticating...'
                          : mode === 'login'
                            ? 'Sign In with Email'
                            : 'Create Firebase Account'}
                      </span>
                    </button>
                  </>
                )}
              </form>

              {/* Google Sign-In */}
              <div className="relative flex items-center py-0.5">
                <div className="flex-grow border-t border-[#04BF55]/20" />
                <span className="shrink mx-3 text-[10px] font-semibold uppercase tracking-wider text-[#8EB89C]">
                  Or SSO Provider
                </span>
                <div className="flex-grow border-t border-[#04BF55]/20" />
              </div>

              <button
                type="button"
                disabled={isBusy}
                onClick={() => {
                  resetFeedback();
                  void onGoogleSignIn();
                }}
                className="w-full py-2.5 px-4 rounded-md bg-[#0D2215] hover:bg-[#13311F] border border-[#04BF55]/35 text-xs font-semibold text-[#FFFFFF] transition-colors flex items-center justify-center gap-2.5 disabled:opacity-60"
              >
                <svg className="w-4 h-4" viewBox="0 0 24 24" aria-hidden="true">
                  <path
                    fill="#EA4335"
                    d="M12 10.2v3.9h5.5c-.2 1.3-1.5 3.9-5.5 3.9-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.9 1.5l2.7-2.6C16.9 3.3 14.7 2.4 12 2.4 6.7 2.4 2.4 6.7 2.4 12s4.3 9.6 9.6 9.6c5.5 0 9.2-3.9 9.2-9.4 0-.6-.1-1.1-.2-1.6H12z"
                  />
                  <path
                    fill="#34A853"
                    d="M3.5 7.4l3.2 2.3C7.5 7.7 9.6 6.2 12 6.2c1.9 0 3.1.8 3.9 1.5l2.7-2.6C16.9 3.3 14.7 2.4 12 2.4 8.2 2.4 4.9 4.5 3.5 7.4z"
                  />
                  <path
                    fill="#FBBC05"
                    d="M12 21.6c2.6 0 4.8-.9 6.4-2.4l-3-2.5c-.8.6-1.9 1-3.4 1-2.6 0-4.8-1.7-5.6-4.1l-3.2 2.5c1.5 3.2 4.9 5.5 8.8 5.5z"
                  />
                  <path
                    fill="#4285F4"
                    d="M21.2 12.2c0-.6-.1-1.2-.2-1.8H12v3.9h5.5c-.3 1.4-1.1 2.4-2.1 3.1l3 2.5c1.8-1.6 2.8-4.1 2.8-7.7z"
                  />
                </svg>
                <span>Continue with Google Sign-In</span>
              </button>

              {/* Invisible reCAPTCHA container required by Firebase Phone Auth */}
              <div id="firebase-recaptcha-container" />

              {onOpenPairDevice && (
                <button
                  type="button"
                  onClick={onOpenPairDevice}
                  className="w-full py-2 px-3 rounded-md bg-[#06110A] hover:bg-[#0D2215] border border-[#04BF55]/35 text-xs font-mono text-[#12DB69] flex items-center justify-center gap-2 cursor-pointer"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  Connecting a Target Device? Enter Pairing Code / Accept Request
                </button>
              )}

              <div className="pt-2 border-t border-[#04BF55]/15 text-[11px] text-[#8EB89C] space-y-1 leading-relaxed">
                <div>
                  • Firebase Auth: Email/Password, Google Sign-In &amp; Phone SMS OTP (`{FIREBASE_CONFIG.projectId}`).
                </div>
                <div>
                  • Cloud Firestore real-time database + FastAPI SOC detection engine (`{FIREBASE_CONFIG.appId}`).
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
