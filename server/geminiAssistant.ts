import { GoogleGenAI, type GenerateContentResponse } from '@google/genai';
import type {
  AptInvestigationRecord,
  DetectionRecord,
  IncidentRecord,
  IntegrationStatus,
  SecurityEventRecord,
} from '../src/types/soc.ts';

const GEMINI_MODEL = 'gemini-4-hydrogen';

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error(
      'GEMINI_API_KEY is not configured. Add a valid key in the Settings > Secrets panel to enable Gemini SOC assistance.',
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export interface GeminiSocAnalysisRequest {
  mode: 'explain_detection' | 'summarize_incident' | 'compare_events' | 'mitre_explain' | 'ask';
  question?: string;
  detection?: DetectionRecord;
  incident?: IncidentRecord;
  investigation?: AptInvestigationRecord;
  relatedEvents?: SecurityEventRecord[];
  integrations?: IntegrationStatus[];
}

export async function runGeminiSocAnalysis(req: GeminiSocAnalysisRequest): Promise<{
  answer: string;
  model: string;
  groundedCount: number;
}> {
  const ai = getAiClient();

  const integrationsSummary = (req.integrations || []).map((i) => ({
    provider: i.provider,
    name: i.name,
    status: i.status,
    lastSyncedAt: i.lastSyncedAt || null,
  }));

  const trimmedEvents = (req.relatedEvents || []).slice(0, 15).map((e) => ({
    id: e.id,
    timestampIso: e.timestampIso,
    source: e.source,
    category: e.category,
    severity: e.severity,
    hostname: e.hostname,
    action: e.action,
    summary: e.summary,
    sourceIp: e.sourceIp,
    destIp: e.destIp,
    destPort: e.destPort,
    protocol: e.protocol,
    username: e.username,
    processName: e.processName,
    commandLine: e.commandLine,
    mitreTechniqueId: e.mitreTechniqueId,
    mitreTactic: e.mitreTactic,
    isDemo: e.isDemo,
  }));

  const contextPayload = {
    mode: req.mode,
    integrationsStatus: integrationsSummary,
    detection: req.detection || null,
    incident: req.incident || null,
    aptInvestigation: req.investigation || null,
    relatedEvents: trimmedEvents,
  };

  const systemInstruction = [
    'You are APT Sentinel SOC Copilot, a senior cybersecurity analyst assistant.',
    'STRICT GROUNDING RULES:',
    '1. Base every claim strictly on the JSON telemetry context provided in the prompt. NEVER invent IP addresses, hostnames, filenames, commands, CVEs, or log entries.',
    '2. NEVER claim an external security tool (Wazuh, Suricata, Zeek, OpenCTI, Elasticsearch) is connected unless its status in integrationsStatus is "connected".',
    '3. Clearly distinguish machine-learning predictions (ML_ISOLATION_FOREST / ML_RANDOM_FOREST), deterministic security rules (RULE_BASED), correlation alerts (CORRELATION), and analyst-confirmed incidents. Never present a single anomaly score as a confirmed cyberattack.',
    '4. If isDemo is true on a record, explicitly note that the record came from controlled DEMO DATA.',
    '5. Never propose executing destructive or unapproved containment actions automatically; state that host isolation and firewall blocking require explicit administrator approval.',
    '6. Keep output structured with clear headings: Plain-Language Summary, Supporting Evidence, MITRE ATT&CK Context, and Recommended Defensive Verification Steps.',
  ].join('\n');

  let taskPrompt = '';
  switch (req.mode) {
    case 'explain_detection':
      taskPrompt =
        'Explain this security detection in simple, clear language for a SOC analyst: why it was flagged as suspicious, how the detection engine (ML vs Rule vs Correlation) scored it, and what defensive verification steps to take next.';
      break;
    case 'summarize_incident':
      taskPrompt =
        'Summarize the incident evidence and related timeline events below, identify any MITRE ATT&CK techniques involved, and provide prioritized defensive investigation and containment verification steps.';
      break;
    case 'compare_events':
      taskPrompt =
        'Compare the related security events in the context below. Highlight shared endpoints, users, IP addresses, timestamps, and whether multi-stage correlation patterns appear.';
      break;
    case 'mitre_explain':
      taskPrompt =
        'Explain the MITRE ATT&CK tactics and techniques observed in the supplied detection/investigation context and how analysts should validate whether this represents benign admin activity or potential intrusion.';
      break;
    default:
      taskPrompt = req.question?.trim() || 'Analyze the supplied SOC telemetry context and advise on next defensive steps.';
  }

  try {
    const response: GenerateContentResponse = await ai.models.generateContent({
      model: GEMINI_MODEL,
      contents: `${taskPrompt}\n\nVerified Backend Telemetry Context:\n${JSON.stringify(contextPayload, null, 2)}`,
      config: {
        systemInstruction,
      },
    });

    const text = response.text?.trim();
    if (!text) {
      throw new Error('Gemini returned an empty response.');
    }

    return {
      answer: text,
      model: GEMINI_MODEL,
      groundedCount: trimmedEvents.length + (req.detection ? 1 : 0) + (req.incident ? 1 : 0),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('PERMISSION_DENIED') || msg.includes('403') || msg.includes('API_KEY_INVALID') || msg.includes('400')) {
      throw new Error('Gemini API key is invalid or unauthorized. Please verify GEMINI_API_KEY in Settings > Secrets.');
    }
    if (msg.includes('RESOURCE_EXHAUSTED') || msg.includes('429')) {
      throw new Error('Gemini API quota exhausted (429). Please retry shortly or check your billing tier in Settings > Secrets.');
    }
    throw new Error(`Gemini analysis failed: ${msg}`);
  }
}
