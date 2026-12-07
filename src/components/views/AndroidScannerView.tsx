import { useEffect, useState } from 'react';
import { RefreshCw, Smartphone } from 'lucide-react';
import { safeFetchJson } from '../../lib/apiClient.ts';
import type { UserRole } from '../../types/soc.ts';
import { AndroidMobileUsbPanel } from './AndroidMobileUsbPanel.tsx';

interface AndroidStatusResponse {
  devices: Array<{
    serial: string;
    model: string;
    manufacturer?: string;
    androidVersion?: string;
    securityPatch?: string;
    connectionState: string;
    usbDebuggingAuthorized: boolean;
    lastScannedAt: string;
  }>;
  applications: Array<{
    deviceSerial: string;
    packageName: string;
    apkSha256?: string | null;
    highRiskPermissions: string[];
    riskLevel: string;
    lastScannedAt: string;
  }>;
}

export function AndroidScannerView({ userRole }: { userRole: UserRole }) {
  const [stored, setStored] = useState<AndroidStatusResponse>({ devices: [], applications: [] });
  const [scanResult, setScanResult] = useState<{ status?: string; message?: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const canScan = userRole !== 'Read-Only Viewer';

  const loadStored = () => {
    void safeFetchJson<AndroidStatusResponse>('/api/apd/android/status').then(setStored).catch(() => undefined);
  };

  useEffect(() => {
    loadStored();
  }, []);

  const handleAdbScan = async () => {
    setBusy(true);
    try {
      const res = await safeFetchJson<{ status: string; message: string }>('/api/apd/android/scan', { method: 'POST' });
      setScanResult(res);
      loadStored();
    } catch (err) {
      setScanResult({ status: 'error', message: err instanceof Error ? err.message : 'ADB scan failed.' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#FFFFFF]">Authorized Android Security Scanner (ADB)</h1>
          <p className="text-xs text-[#8EB89C] mt-1">
            Read-only diagnostics for device-owner / USB-debugging authorized Android devices: OS build, security patch,
            third-party package permissions, and APK SHA-256 verification. Never bypasses locks or reads personal data.
          </p>
        </div>
        {canScan && (
          <button
            type="button"
            disabled={busy}
            onClick={handleAdbScan}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md bg-[#04A84B] hover:bg-[#05C257] disabled:opacity-50 text-[#FFFFFF] transition-colors w-fit"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            {busy ? 'Checking ADB...' : 'Scan Connected ADB Devices'}
          </button>
        )}
      </div>

      <div className="p-4 rounded-md bg-[#09180F] border border-[#04BF55]/25 flex items-start gap-3 text-xs">
        <Smartphone className="w-4 h-4 text-[#04BF55] mt-0.5 shrink-0" />
        <div className="space-y-1">
          <div className="font-semibold text-[#FFFFFF]">
            ADB Status:{' '}
            <span className={scanResult?.status === 'connected' ? 'text-[#12DB69]' : 'text-[#FACC15]'}>
              {scanResult?.status || (stored.devices.length ? 'stored_history' : 'NOT CONNECTED')}
            </span>
          </div>
          <div className="text-[#8EB89C]">
            {scanResult?.message ||
              'Connect an authorized Android phone via USB debugging (`adb devices`) or configure ADB_PATH on the host and click Scan.'}
          </div>
        </div>
      </div>

      <div className="rounded-md bg-[#09180F] border border-[#04BF55]/25 overflow-hidden">
        <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-[#FFFFFF]">Authorized Android Packages &amp; Permission Risk</h3>
          <span className="text-xs font-mono text-[#12DB69]">{stored.applications.length} apps</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#04BF55]/30 bg-[#0D2215] text-[#12DB69]">
                <th className="py-2.5 px-3">Device Serial</th>
                <th className="py-2.5 px-3">Package Name</th>
                <th className="py-2.5 px-3">APK SHA-256</th>
                <th className="py-2.5 px-3">High-Risk Permissions</th>
                <th className="py-2.5 px-3">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#04BF55]/15">
              {stored.applications.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-[#8EB89C]">
                    No authorized Android ADB scan records yet.
                  </td>
                </tr>
              ) : (
                stored.applications.map((a, idx) => (
                  <tr key={`${a.deviceSerial}-${a.packageName}-${idx}`}>
                    <td className="py-2.5 px-3 font-mono text-[#8EB89C]">{a.deviceSerial}</td>
                    <td className="py-2.5 px-3 font-mono text-[#FFFFFF]">{a.packageName}</td>
                    <td className="py-2.5 px-3 font-mono text-[#8EB89C]">{a.apkSha256 ? `${a.apkSha256.slice(0, 14)}...` : 'unavailable'}</td>
                    <td className="py-2.5 px-3 text-[#EBF5EE]">{a.highRiskPermissions.length ? a.highRiskPermissions.join(', ') : 'None flagged'}</td>
                    <td className="py-2.5 px-3 font-mono uppercase font-bold text-[#FDBA74]">{a.riskLevel}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live USB / WPD / MTP Universal Mobile Detection, Permission & Microsoft Defender Scan */}
      <AndroidMobileUsbPanel
        canOperate={canScan}
        refreshTrigger={0}
        onLog={() => undefined}
      />
    </div>
  );
}
