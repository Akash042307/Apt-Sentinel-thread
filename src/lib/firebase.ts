import { getApp, getApps, initializeApp, type FirebaseApp } from 'firebase/app';
import { getAuth, GoogleAuthProvider, type Auth } from 'firebase/auth';
import { getFirestore, type Firestore } from 'firebase/firestore';

export const FIREBASE_CONFIG = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY || 'AIzaSyDCiHDi91Zvn78TBh5088WzZt-Lpln37Gg',
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN || 'apt-sentinel-thread.firebaseapp.com',
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID || 'apt-sentinel-thread',
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET || 'apt-sentinel-thread.firebasestorage.app',
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID || '240477264176',
  appId: import.meta.env.VITE_FIREBASE_APP_ID || '1:240477264176:web:228497fc27b156013d90f5',
};

export const firebaseApp: FirebaseApp = getApps().length > 0 ? getApp() : initializeApp(FIREBASE_CONFIG);
export const firebaseAuth: Auth = getAuth(firebaseApp);

const firestoreDbId = (import.meta.env.VITE_FIRESTORE_DATABASE_ID || '').trim();
export const firestoreDb: Firestore = firestoreDbId
  ? getFirestore(firebaseApp, firestoreDbId)
  : getFirestore(firebaseApp);

export const googleAuthProvider = new GoogleAuthProvider();
googleAuthProvider.addScope('email');
googleAuthProvider.addScope('profile');
googleAuthProvider.setCustomParameters({ prompt: 'select_account' });
