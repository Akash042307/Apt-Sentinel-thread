# APT Sentinel — Architecture & Transformation Blueprint (Stages 1 & 2)

## 1. Stage 1 Inspection: Current Project Architecture

### 1.1 Frontend (React 19 + TypeScript + Vite + Tailwind CSS v4)
- **Entry & Shell**: `index.html`, `src/main.tsx`, `src/App.tsx`, `src/index.css`
- **Theme (Preserved)**: Deep Pine (`#040B06` canvas, `#06110A` sidebar, `#09180F` cards, `#0D2215` inset panels), Proxima Emerald (`#04BF55` / `#12DB69`), Crisp White (`#FFFFFF` / `#EBF5EE`), `Outfit` / `DM Sans` / `JetBrains Mono`.
- **Navigation (`src/components/Sidebar.tsx`, `NavSection` in `src/types/soc.ts`)**:
  1. `overview` — `src/components/views/OverviewView.tsx`
  2. `live-monitoring` — `src/components/views/LiveMonitoringView.tsx`
  3. `threat-detection` — `src/components/views/ThreatDetectionView.tsx`
  4. `apt-investigation` — `src/components/views/AptInvestigationView.tsx`
  5. `mitre-attack` — `src/components/views/MitreAttackView.tsx`
  6. `network-security` — `src/components/views/NetworkSecurityView.tsx`
  7. `endpoints` — `src/components/views/EndpointsView.tsx`
  8. `threat-intelligence` — `src/components/views/ThreatIntelView.tsx`
  9. `incident-response` — `src/components/views/IncidentResponseView.tsx`
  10. `reports` — `src/components/views/ReportsView.tsx`
  11. `settings` — `src/components/views/SettingsView.tsx`
- **Core UI & Visualization Components (`src/components/`)**:
  - `LoginScreen.tsx`, `Sidebar.tsx`, `ErrorBoundary.tsx`, `GeminiAssistantPanel.tsx`, `GlobalThreatMap.tsx`
  - `MagicBento.tsx` (+ `MagicBento.css`), `StaggeredMenu.tsx` (+ `StaggeredMenu.css`), `CyberCircuitCanvas.tsx`, `SphericalConstellation.tsx`, `TerminalRain.tsx`, `TechText.tsx`, `ParticleChart.tsx`, `SimpleGraph.tsx`, `WebGLShaderButton.tsx`
- **Client Data Layer (`src/lib/`)**:
  - `src/lib/apiClient.ts` — `apiFetch()` wrapper around `fetch()` with `credentials: 'include'` and `X-Requested-With: XMLHttpRequest`.
  - `src/lib/socStore.ts` — polls `/api/soc/collections/:name` every 12s and mutates `/api/soc/*` endpoints.
  - `src/lib/reportGenerator.ts` — client-side PDF export via `jspdf`.
  - WebSocket client in `src/App.tsx` connecting to `/ws`.

### 1.2 Current Backend (Express + Vite + JSON Flat-File Store)
- **Primary HTTP/WS Server**: `server.ts` (Express 4 + `ws` WebSocketServer + Vite dev middleware on port `3000`).
- **Persistence**: Local JSON files via `server/socLocalStore.ts` (`data/soc-collections.json`) and `server/telemetryStore.ts` (`data/telemetry-state.json`). No PostgreSQL or Alembic migrations yet.
- **Submodules (`server/`)**:
  - `server/detectionEngine.ts`: Shells out to `python3 ml/apt_ml_engine.py` and `ml/python_security_engine.py` plus TypeScript correlation logic.
  - `server/hostMonitor.ts`: Uses Linux `ps` and `ss` via `execFile` (not compatible with Windows 11 host inspection).
  - `server/integrations.ts`: Environment status checks and SSRF-safe outbound validation.
  - `server/logCollectors.ts`: Suricata EVE JSON parser, Zeek JSON/TSV parser, MITRE STIX fetch.
  - `server/wazuhCollector.ts`: Wazuh Manager API polling and alert normalization.
  - `server/mitreCatalog.ts`: 11 APT kill-chain stages and MITRE ATT&CK techniques (also imported directly by `src/components/views/MitreAttackView.tsx`).
  - `server/geminiAssistant.ts`: `@google/genai` integration with strict telemetry grounding.
  - `server/agentTemplates.ts`: Generates downloadable `sentinel_agent.py`.
- **Existing Python Prototype**:
  - `python_service/main.py`: Standalone FastAPI prototype (`/health`, `/rules`, `/events/process`, `/detect`, `/collect/wazuh`, `/collect/suricata`, `/collect/zeek`, `/enrich/opencti`) using synthetic scikit-learn data and no database/auth.
  - `ml/apt_ml_engine.py` & `ml/python_security_engine.py`: Pure-Python Isolation Forest, CART Random Forest, and configurable rules (`data/detection_rules.json`).

### 1.3 Key Gaps Identified for Transformation
1. **Primary Backend**: Replace Express flat-file backend (`server.ts`) as primary API with **Python 3.11+/3.12+ FastAPI + SQLAlchemy + Pydantic + Alembic + PostgreSQL** (`backend/`).
2. **Authentication & RBAC**: Replace passwordless local operator login (`LoginScreen.tsx` + `/api/soc/operator`) with **Argon2** password hashing, **JWT** authentication, login history, failed login tracking, and RBAC.
3. **Windows 11 System Monitoring**: Replace Linux-only `ps`/`ss` checks in `hostMonitor.ts` with a real **`psutil` + `platform` + safe `subprocess` Windows 11 monitoring agent** and `/api/system/*` + `/api/devices/*` endpoints.
4. **Security Tool Persistence**: Store Wazuh agents/alerts, Suricata EVE alerts, Zeek (`conn.log`, `dns.log`, `http.log`, `ssl.log`, `notice.log`), ML predictions, MITRE techniques, incident reports, and audit logs in **PostgreSQL**.
5. **PHP 8.3+ Admin Portal**: Build the separate `php/` module with **PDO (`pdo_pgsql`)**, secure sessions, CSRF protection, user/role/status management, audit log viewing, and security report viewing sharing the same PostgreSQL database.
6. **Frontend Integration**: Add `axios` client + Auth/JWT context (`src/services/`, `src/context/`, `src/hooks/`) and integrate all 15 dashboard capabilities into the existing 11 preserved views without altering theme, colors, layout, or navigation aesthetics.

---

## 2. Stage 2 Mapping: Frontend Views to Target Modules

| Target Capability | Existing Preserved React View / Location | Backend Endpoints |
|---|---|---|
| 1. Main Dashboard | `src/components/views/OverviewView.tsx` | `/api/system/metrics`, `/api/alerts`, `/api/integrations/status` |
| 2. System Monitoring & 3. CPU/RAM/Disk | `OverviewView.tsx`, `EndpointsView.tsx`, `LiveMonitoringView.tsx` | `/api/system/info`, `/api/system/metrics`, `/api/system/processes` |
| 4. Device Management | `src/components/views/EndpointsView.tsx` | `/api/devices`, `/api/devices/register`, `/api/devices/{id}` |
| 5. Security Alerts | `ThreatDetectionView.tsx`, `LiveMonitoringView.tsx` | `/api/alerts`, `/api/alerts/{id}`, `/api/alerts/{id}/status`, `WS /ws/monitoring` |
| 6. Wazuh Monitoring | `EndpointsView.tsx`, `SettingsView.tsx` | `/api/wazuh/status`, `/api/wazuh/agents`, `/api/wazuh/alerts` |
| 7. Suricata & 8. Zeek Network Analysis | `src/components/views/NetworkSecurityView.tsx` | `/api/suricata/*`, `/api/zeek/*` |
| 9. AI Threat Detection (ML) | `src/components/views/ThreatDetectionView.tsx` | `/api/ml/status`, `/api/ml/analyze`, `/api/ml/predictions` |
| 10. MITRE ATT&CK Explorer | `src/components/views/MitreAttackView.tsx` | `/api/mitre/techniques`, `/api/mitre/alerts/{id}` |
| 11. Gemini AI Assistant | `src/components/GeminiAssistantPanel.tsx` | `/api/ai/analyze-alert`, `/api/ai/explain-event` |
| 12. Incident Reports | `src/components/views/ReportsView.tsx` | `/api/reports`, `/api/reports/generate` |
| 13. User Management & 15. Integration Settings | `src/components/views/SettingsView.tsx` | `/api/auth/*`, `/api/integrations/status` |
| 14. PHP Admin Portal | Linked from `SettingsView.tsx` (`php/` app) | PHP 8.3+ Admin Portal (`/php-admin/`) |

---

## 3. Directory Structure (Stage 2 Scaffold)
- `src/` — Preserved React + TypeScript + Tailwind frontend (adding `src/services/`, `src/hooks/`, `src/context/`, `src/charts/` in Stage 14)
- `backend/` — FastAPI + SQLAlchemy + Alembic + ML + Integrations + Windows 11 Agent (`app/`, `tests/`)
- `php/` — PHP 8.3+ Admin Management Portal (`public/`, `src/`, `config/`, `routes/`)
- `database/` — PostgreSQL initialization (`init.sql`) and migration scripts (`migrations/`)
- `monitoring/` — Separate service configurations for `wazuh/`, `suricata/`, and `zeek/`
