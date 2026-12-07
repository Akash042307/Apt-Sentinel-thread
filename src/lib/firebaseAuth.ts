import {
  createUserWithEmailAndPassword,
  getRedirectResult,
  RecaptchaVerifier,
  signInWithEmailAndPassword,
  signInWithPhoneNumber,
  signInWithPopup,
  signInWithRedirect,
  signOut,
  updateProfile,
  type ConfirmationResult,
  type User as FirebaseUser,
} from 'firebase/auth';
import { firebaseAuth, googleAuthProvider } from './firebase.ts';
import type { SocUser, UserRole } from '../types/soc.ts';

export function formatFirebaseAuthError(err: unknown): string {
  const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: string }).code || '') : '';
  const message = err instanceof Error ? err.message : String(err || 'Authentication failed.');

  switch (code) {
    case 'auth/invalid-credential':
    case 'auth/wrong-password':
    case 'auth/user-not-found':
      return 'Invalid email or password for Firebase Authentication.';
    case 'auth/email-already-in-use':
      return 'An account with this email already exists in Firebase Authentication.';
    case 'auth/weak-password':
      return 'Password must be at least 6 characters (8+ recommended).';
    case 'auth/invalid-email':
      return 'Please enter a valid email address.';
    case 'auth/unauthorized-domain':
      return `Domain "${typeof window !== 'undefined' ? window.location.hostname : 'localhost'}" is not in Firebase Console > Authentication > Settings > Authorized domains.`;
    case 'auth/operation-not-allowed':
      return 'This sign-in provider is not enabled yet in Firebase Console > Authentication > Sign-in method.';
    case 'auth/popup-closed-by-user':
      return 'Google sign-in popup was closed before completing authentication.';
    case 'auth/popup-blocked':
      return 'Popup was blocked by the browser. Please allow popups for this site and try again.';
    case 'auth/invalid-phone-number':
      return 'Invalid phone number. Use E.164 format with country code (for example, +919876543210 or +15551234567).';
    case 'auth/missing-phone-number':
      return 'Please enter your phone number with country code.';
    case 'auth/invalid-verification-code':
      return 'Incorrect 6-digit SMS verification code. Please check the code and retry.';
    case 'auth/code-expired':
      return 'The SMS verification code expired. Request a new OTP code.';
    case 'auth/too-many-requests':
      return 'Too many authentication attempts. Please wait a moment and try again.';
    case 'auth/billing-not-enabled':
      return 'Phone SMS authentication requires Firebase project billing/test phone numbers configured in Firebase Console.';
    case 'auth/captcha-check-failed':
      return 'reCAPTCHA verification failed. Refresh or retry sending the OTP.';
    case 'auth/network-request-failed':
      return 'Network error contacting Firebase Authentication. Check your internet connection or ad-blocker.';
    case 'auth/user-disabled':
      return 'This Firebase user account has been disabled.';
    default:
      return message.replace(/^Firebase:\s*/i, '');
  }
}

function toFirebaseAuthError(err: unknown): Error & { code?: string } {
  const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: string }).code || '') : '';
  const wrapped = new Error(formatFirebaseAuthError(err)) as Error & { code?: string };
  if (code) wrapped.code = code;
  return wrapped;
}

export function normalizePhoneE164(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('+')) {
    return `+${trimmed.slice(1).replace(/\D/g, '')}`;
  }
  const digits = trimmed.replace(/\D/g, '');
  if (digits.length === 10) {
    // Convenience default for 10-digit Indian numbers if user omits +91; otherwise requires +countrycode
    return `+91${digits}`;
  }
  return `+${digits}`;
}

export function extractFirebaseProviderId(user: FirebaseUser): string {
  const providerId = user.providerData?.[0]?.providerId;
  if (providerId === 'google.com') return 'google';
  if (providerId === 'phone') return 'phone';
  if (providerId === 'password') return 'email';
  return providerId || 'firebase';
}

export function firebaseUserToSocUser(
  user: FirebaseUser,
  override?: Partial<Pick<SocUser, 'role' | 'department' | 'displayName'>>,
): SocUser {
  const provider = extractFirebaseProviderId(user);
  const fallbackName =
    user.displayName ||
    (user.email ? user.email.split('@')[0] : '') ||
    user.phoneNumber ||
    'SOC Operator';

  return {
    uid: user.uid,
    email: user.email || '',
    phoneNumber: user.phoneNumber || undefined,
    displayName: override?.displayName || fallbackName,
    photoURL: user.photoURL || undefined,
    emailVerified: user.emailVerified,
    authProvider: `firebase:${provider}`,
    role: (override?.role || 'Security Analyst') as UserRole,
    department: override?.department || 'SOC Operations',
  };
}

export async function signInWithFirebaseEmail(email: string, password: string): Promise<FirebaseUser> {
  try {
    const cred = await signInWithEmailAndPassword(firebaseAuth, email.trim(), password);
    return cred.user;
  } catch (err) {
    throw toFirebaseAuthError(err);
  }
}

export async function registerWithFirebaseEmail(payload: {
  email: string;
  password: string;
  fullName: string;
}): Promise<FirebaseUser> {
  try {
    const cred = await createUserWithEmailAndPassword(firebaseAuth, payload.email.trim(), payload.password);
    if (payload.fullName.trim()) {
      await updateProfile(cred.user, { displayName: payload.fullName.trim() }).catch(() => undefined);
    }
    return cred.user;
  } catch (err) {
    throw toFirebaseAuthError(err);
  }
}

export async function signInWithFirebaseGoogle(): Promise<FirebaseUser> {
  try {
    const cred = await signInWithPopup(firebaseAuth, googleAuthProvider);
    return cred.user;
  } catch (err) {
    const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: string }).code || '') : '';
    if (code === 'auth/popup-blocked') {
      await signInWithRedirect(firebaseAuth, googleAuthProvider);
      throw new Error('Redirecting to Google sign-in...');
    }
    throw toFirebaseAuthError(err);
  }
}

export async function consumeFirebaseRedirectResult(): Promise<FirebaseUser | null> {
  try {
    const res = await getRedirectResult(firebaseAuth);
    return res?.user ?? null;
  } catch {
    return null;
  }
}

export function createPhoneRecaptcha(containerId: string): RecaptchaVerifier {
  return new RecaptchaVerifier(firebaseAuth, containerId, {
    size: 'invisible',
  });
}

export async function startFirebasePhoneSignIn(
  phoneInput: string,
  recaptchaVerifier: RecaptchaVerifier,
): Promise<ConfirmationResult> {
  const e164 = normalizePhoneE164(phoneInput);
  if (!/^\+[1-9]\d{6,14}$/.test(e164)) {
    throw new Error('Enter a valid phone number with country code (e.g. +919876543210).');
  }
  try {
    return await signInWithPhoneNumber(firebaseAuth, e164, recaptchaVerifier);
  } catch (err) {
    throw toFirebaseAuthError(err);
  }
}

export async function completeFirebasePhoneSignIn(
  confirmationResult: ConfirmationResult,
  otpCode: string,
): Promise<FirebaseUser> {
  const cleanCode = otpCode.trim();
  if (!/^\d{6}$/.test(cleanCode)) {
    throw new Error('Please enter the 6-digit OTP verification code.');
  }
  try {
    const cred = await confirmationResult.confirm(cleanCode);
    return cred.user;
  } catch (err) {
    throw toFirebaseAuthError(err);
  }
}

export async function signOutFirebase(): Promise<void> {
  await signOut(firebaseAuth).catch(() => undefined);
}
