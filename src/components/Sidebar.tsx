import {
  LayoutDashboard,
  Activity,
  BrainCircuit,
  GitBranch,
  Grid3X3,
  Network,
  Server,
  Radar,
  ShieldAlert,
  FileText,
  Settings,
  Bug,
  ShieldCheck,
  Smartphone,
  Usb,
  LogOut,
  X,
  Globe,
  Laptop,
  Router,
} from 'lucide-react';
import { TechText } from './TechText.tsx';
import type { NavSection, SocUser } from '../types/soc.ts';

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  user: SocUser;
  onSignOut: () => void;
  openIncidentsCount: number;
  criticalAlertsCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'live-monitoring', label: 'Live Monitoring', icon: Activity },
  { id: 'public-ip-monitor', label: 'Public IP Monitor', icon: Globe },
  { id: 'authorized-device-monitor', label: 'Authorized Device Monitor', icon: Laptop },
  { id: 'network-gateway', label: 'Network Gateway', icon: Router },
  { id: 'threat-detection', label: 'Threat Detection', icon: BrainCircuit },
  { id: 'apt-investigation', label: 'APT Investigation', icon: GitBranch },
  { id: 'mitre-attack', label: 'MITRE ATT&CK', icon: Grid3X3 },
  { id: 'network-security', label: 'Network Security', icon: Network },
  { id: 'endpoints', label: 'Endpoints', icon: Server },
  { id: 'malware-scanner', label: 'Malware & YARA', icon: Bug },
  { id: 'host-defense', label: 'Host Defense & FIM', icon: ShieldCheck },
  { id: 'usb-guard', label: 'USB & Permission SOC', icon: Usb },
  { id: 'android-scanner', label: 'Android Scanner', icon: Smartphone },
  { id: 'threat-intelligence', label: 'Threat Intelligence', icon: Radar },
  { id: 'incident-response', label: 'Incident Response', icon: ShieldAlert },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({
  active,
  onSelect,
  user,
  onSignOut,
  openIncidentsCount,
  criticalAlertsCount,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navBody = (
    <div className="flex flex-col h-full bg-[#06110A] border-r border-[#04BF55]/20 w-64 text-[#EBF5EE]">
      <div className="px-4 py-3 border-b border-[#04BF55]/20 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <div className="w-8 h-8 rounded-md bg-[#04BF55] border border-[#12DB69]/60 flex items-center justify-center overflow-hidden shrink-0 shadow-sm shadow-[#04BF55]/25">
            <img
              src={`${import.meta.env.BASE_URL}assets/aistudio/Spy_agent_hacker_icon_isolated_on_white_background__4ea63ee7.jpg`}
              alt="Logo"
              className="w-6 h-6 object-contain mix-blend-multiply"
            />
          </div>
          <div className="h-8 flex-1 min-w-0">
            <TechText
              text="APT SENTINEL"
              fontFamily="'Plus Jakarta Sans', sans-serif"
              fontWeight={700}
              fontSize={22}
              letterSpacing={-0.02}
              align="left"
              color="#FFFFFF"
              secondaryColor="#04BF55"
              splitIndex={4}
              accentColor="#04BF55"
              reveal="letter"
              dashLength={3}
              dashGap={2}
              strokeWidth={1.2}
              specks={8}
              selection={true}
              labels={false}
              draggable={true}
              bounce={0.4}
              sweep={true}
              speed={0.85}
              clickKick={true}
              intro="type"
              introDuration={1.4}
              guides={false}
              glow={false}
            />
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 text-[#EBF5EE]/80 hover:text-[#04BF55]"
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1" aria-label="Primary SOC Navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          const count =
            item.id === 'incident-response'
              ? openIncidentsCount
              : item.id === 'threat-detection'
                ? criticalAlertsCount
                : 0;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelect(item.id);
                onCloseMobile();
              }}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-md text-sm transition-colors whitespace-nowrap ${
                isActive
                  ? 'bg-[#04A84B] text-[#FFFFFF] font-semibold border border-[#12DB69]/60 shadow-sm shadow-[#04BF55]/30'
                  : 'text-[#EBF5EE]/85 hover:text-[#FFFFFF] hover:bg-[#0D2215] border border-transparent'
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#FFFFFF]' : 'text-[#04BF55]/85'}`} />
                <span className="truncate">{item.label}</span>
              </span>
              {count > 0 && (
                <span
                  className={`font-mono tabular-nums text-xs font-semibold ml-2 ${
                    isActive ? 'text-[#FFFFFF]' : 'text-[#12DB69]'
                  }`}
                >
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-[#04BF55]/20 space-y-3">
        <div className="flex items-center gap-2.5 min-w-0">
          {user.photoURL ? (
            <img
              src={user.photoURL}
              alt={user.displayName}
              referrerPolicy="no-referrer"
              className="w-9 h-9 rounded-full object-cover border border-[#04BF55]/60 shrink-0"
            />
          ) : (
            <div className="w-9 h-9 rounded-full bg-[#0D2215] border border-[#04BF55]/45 flex items-center justify-center text-xs font-bold text-[#12DB69] shrink-0">
              {(user.displayName || user.email || 'SO').slice(0, 2).toUpperCase()}
            </div>
          )}
          <div className="space-y-0.5 min-w-0">
            <div className="text-xs font-semibold text-[#FFFFFF] truncate">{user.displayName}</div>
            <div className="text-[11px] text-[#12DB69] font-medium truncate">{user.role}</div>
            <div className="text-[11px] text-[#8EB89C] truncate">{user.email}</div>
          </div>
        </div>
        <button
          type="button"
          onClick={onSignOut}
          className="cyber-btn-tactile w-full flex items-center justify-center gap-2 px-3 py-2 rounded-md text-xs font-semibold text-[#EBF5EE] bg-[#0D2215] hover:bg-[#04A84B] hover:text-[#FFFFFF] border border-[#04BF55]/30 hover:border-[#12DB69] transition-colors whitespace-nowrap"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block h-full shrink-0">{navBody}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-[#040B06]/85" onClick={onCloseMobile} />
          <div className="relative z-10 h-full">{navBody}</div>
        </div>
      )}
    </>
  );
}
