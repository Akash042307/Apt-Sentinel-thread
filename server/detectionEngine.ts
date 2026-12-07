import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import type {
  AptInvestigationRecord,
  AptTimelineStep,
  DetectionRecord,
  DetectionRuleConfig,
  MlModelMetrics,
  SecurityEventRecord,
  Severity,
} from '../src/types/soc.ts';
import { findTechnique } from './mitreCatalog.ts';

const execFileAsync = promisify(execFile);
const ML_SCRIPT = path.resolve(process.cwd(), 'ml', 'apt_ml_engine.py');
const PY_ENGINE_SCRIPT = path.resolve(process.cwd(), 'ml', 'python_security_engine.py');
const ALLOWED_DATASETS = new Set(['CIC-IDS2017', 'CSE-CIC-IDS2018', 'UNSW-NB15', 'BETH']);

export interface MlFeatureVector {
  login_freq_per_min: number;
  failed_auth_ratio: number;
  off_hours_score: number;
  unique_dest_ports: number;
  bytes_out_log10: number;
  process_entropy: number;
  dns_nxdomain_ratio: number;
  lateral_smb_rdp_count: number;
}

export interface MlPredictionResult {
  anomalyScore: number;
  isAnomalous: boolean;
  predictedClass: string;
  confidence: number;
  classProbabilities: Record<string, number>;
  topDeviatingFeatures: string[];
  dataset: string;
}

export async function getMlMetrics(): Promise<MlModelMetrics> {
  const { stdout } = await execFileAsync('python3', [ML_SCRIPT, 'metrics'], {
    timeout: 15000,
    maxBuffer: 1024 * 1024 * 4,
  });
  return JSON.parse(stdout) as MlModelMetrics;
}

export async function trainMlModel(dataset: string): Promise<MlModelMetrics> {
  const safeDataset = ALLOWED_DATASETS.has(dataset) ? dataset : 'CIC-IDS2017';
  const { stdout } = await execFileAsync('python3', [ML_SCRIPT, 'train', safeDataset], {
    timeout: 30000,
    maxBuffer: 1024 * 1024 * 4,
  });
  return JSON.parse(stdout) as MlModelMetrics;
}

export function runMlInference(features: MlFeatureVector): Promise<MlPredictionResult> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'python3',
      [ML_SCRIPT, 'predict'],
      { timeout: 10000, maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr || error.message));
          return;
        }
        try {
          resolve(JSON.parse(stdout) as MlPredictionResult);
        } catch (parseErr) {
          reject(parseErr);
        }
      },
    );
    child.stdin?.write(JSON.stringify(features));
    child.stdin?.end();
  });
}

export async function getDetectionRules(): Promise<DetectionRuleConfig[]> {
  const { stdout } = await execFileAsync('python3', [PY_ENGINE_SCRIPT, 'rules-get'], {
    timeout: 10000,
    maxBuffer: 1024 * 1024,
  });
  const parsed = JSON.parse(stdout) as { rules?: DetectionRuleConfig[] };
  return Array.isArray(parsed.rules) ? parsed.rules : [];
}

export function saveDetectionRules(rules: DetectionRuleConfig[]): Promise<DetectionRuleConfig[]> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'python3',
      [PY_ENGINE_SCRIPT, 'rules-save'],
      { timeout: 10000, maxBuffer: 1024 * 1024 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr || error.message));
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as { rules?: DetectionRuleConfig[] };
          resolve(Array.isArray(parsed.rules) ? parsed.rules : []);
        } catch (parseErr) {
          reject(parseErr);
        }
      },
    );
    child.stdin?.write(JSON.stringify({ rules }));
    child.stdin?.end();
  });
}

export function runPythonSecurityEngine(
  ev: SecurityEventRecord,
  recentEvents: SecurityEventRecord[],
  features: MlFeatureVector,
): Promise<{
  ruleDetections: DetectionRecord[];
  mlPrediction: MlPredictionResult;
  rulesEvaluated: number;
}> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      'python3',
      [PY_ENGINE_SCRIPT, 'analyze'],
      { timeout: 12000, maxBuffer: 1024 * 1024 * 2 },
      (error, stdout, stderr) => {
        if (error) {
          reject(new Error(stderr || error.message));
          return;
        }
        try {
          resolve(
            JSON.parse(stdout) as {
              ruleDetections: DetectionRecord[];
              mlPrediction: MlPredictionResult;
              rulesEvaluated: number;
            },
          );
        } catch (parseErr) {
          reject(parseErr);
        }
      },
    );
    child.stdin?.write(
      JSON.stringify({
        event: ev,
        recentEvents: recentEvents.slice(-80),
        features,
      }),
    );
    child.stdin?.end();
  });
}

function shannonEntropy(input: string): number {
  if (!input) return 1.8;
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function extractFeaturesFromEvent(
  ev: SecurityEventRecord,
  context: { recentFailedAuthCount: number; recentUniquePorts: number; recentLateralHops: number },
): MlFeatureVector {
  const hourUtc = ev.timestampIso ? new Date(ev.timestampIso).getUTCHours() : new Date().getUTCHours();
  const isOffHours = hourUtc < 6 || hourUtc > 21;
  const cmdEntropy = ev.commandLine ? shannonEntropy(ev.commandLine) : 2.3;
  const bytesOut = ev.bytesTransferred && ev.bytesTransferred > 0 ? Math.log10(ev.bytesTransferred) : 2.9;

  const isFailedAuth = ev.category === 'authentication' && /fail|denied|invalid|brute/i.test(ev.action + ev.summary);
  const isDnsSuspicious = ev.category === 'dns' && /nxdomain|dga|tunnel|txt/i.test(ev.action + ev.summary);
  const isLateral = /smb|445|3389|rdp|winrm|psexec|lateral/i.test(
    `${ev.action} ${ev.summary} ${ev.destPort ?? ''}`,
  );

  return {
    login_freq_per_min: isFailedAuth ? Math.max(18, context.recentFailedAuthCount * 4) : 2.4,
    failed_auth_ratio: isFailedAuth ? 0.86 : 0.04,
    off_hours_score: isOffHours ? 0.78 : 0.14,
    unique_dest_ports: Math.max(ev.destPort ? 2 : 1, context.recentUniquePorts),
    bytes_out_log10: Number(bytesOut.toFixed(3)),
    process_entropy: ev.commandLine ? Math.max(cmdEntropy, /encoded|base64|-enc|powershell/i.test(ev.commandLine) ? 5.9 : cmdEntropy) : 2.4,
    dns_nxdomain_ratio: isDnsSuspicious ? 0.64 : 0.04,
    lateral_smb_rdp_count: isLateral ? Math.max(7, context.recentLateralHops) : context.recentLateralHops,
  };
}

function mapClassToMitre(predictedClass: string): {
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  recommendedAction: string;
} {
  switch (predictedClass) {
    case 'brute_force':
      return {
        tactic: 'Credential Access',
        techniqueId: 'T1110',
        techniqueName: 'Brute Force',
        recommendedAction: 'Enforce MFA, rate-limit SSH/RDP gateway, and review source IP reputation.',
      };
    case 'port_scan':
      return {
        tactic: 'Discovery',
        techniqueId: 'T1046',
        techniqueName: 'Network Service Discovery',
        recommendedAction: 'Inspect host network socket table and block unauthorized internal scanner.',
      };
    case 'c2_beacon':
      return {
        tactic: 'Command and Control',
        techniqueId: 'T1071',
        techniqueName: 'Application Layer Protocol',
        recommendedAction: 'Sinkhole destination domain, capture PCAP via Zeek, and request host isolation approval.',
      };
    case 'exfiltration':
      return {
        tactic: 'Exfiltration',
        techniqueId: 'T1041',
        techniqueName: 'Exfiltration Over C2 Channel',
        recommendedAction: 'Block egress flow at perimeter firewall and audit accessed sensitive directories.',
      };
    case 'lateral_movement':
      return {
        tactic: 'Lateral Movement',
        techniqueId: 'T1021',
        techniqueName: 'Remote Services',
        recommendedAction: 'Revoke Kerberos/NTLM session tickets and isolate source endpoint upon admin approval.',
      };
    case 'privilege_escalation':
      return {
        tactic: 'Privilege Escalation',
        techniqueId: 'T1548',
        techniqueName: 'Abuse Elevation Control Mechanism',
        recommendedAction: 'Terminate unauthorized elevated process tree and audit sudoers/SAM permissions.',
      };
    default:
      return {
        tactic: 'Execution',
        techniqueId: 'T1059',
        techniqueName: 'Command and Scripting Interpreter',
        recommendedAction: 'Verify process parent lineage and collect Wazuh forensic triage bundle.',
      };
  }
}

export function evaluateDeterministicRules(ev: SecurityEventRecord): DetectionRecord | null {
  const text = `${ev.action} ${ev.summary} ${ev.commandLine ?? ''} ${ev.processName ?? ''}`.toLowerCase();

  let match: {
    category: string;
    severity: Severity;
    riskScore: number;
    techniqueId: string;
    explanation: string;
    recommendedAction: string;
  } | null = null;

  if (/lsass|mimikatz|procdump|credential dump|sam hive/.test(text)) {
    match = {
      category: 'Credential Dumping Indicator',
      severity: 'critical',
      riskScore: 94,
      techniqueId: 'T1003',
      explanation: `Deterministic rule matched credential access artifact in event "${ev.action}" on ${ev.hostname}.`,
      recommendedAction: 'Rotate affected host & domain credentials immediately and request endpoint isolation.',
    };
  } else if (/powershell.*-enc|base64.*\|.*(bash|sh)|chmod \+x \/tmp/.test(text)) {
    match = {
      category: 'Suspicious Obfuscated Execution',
      severity: 'high',
      riskScore: 84,
      techniqueId: 'T1059',
      explanation: `Deterministic rule detected encoded or temporary-path script execution on ${ev.hostname}.`,
      recommendedAction: 'Decode command payload, inspect parent process PID, and quarantine dropped binary.',
    };
  } else if (/schtasks|crontab|systemctl enable|\/etc\/cron/.test(text)) {
    match = {
      category: 'Persistence Mechanism Creation',
      severity: 'high',
      riskScore: 81,
      techniqueId: 'T1053',
      explanation: `Scheduled task or systemd persistence modification observed via ${ev.source} on ${ev.hostname}.`,
      recommendedAction: 'Inspect scheduled task payload and remove unauthorized persistence entry.',
    };
  } else if (/wevtutil cl|truncate.*auth\.log|rm -rf \/var\/log/.test(text)) {
    match = {
      category: 'Security Log Tampering',
      severity: 'critical',
      riskScore: 92,
      techniqueId: 'T1070',
      explanation: `Log clearing command detected on ${ev.hostname}, indicating defense evasion activity.`,
      recommendedAction: 'Verify remote SIEM/Wazuh forwarder integrity and escalate to Incident Response.',
    };
  } else if (ev.category === 'network' && (ev.bytesTransferred ?? 0) > 25_000_000) {
    match = {
      category: 'Large Outbound Data Transfer',
      severity: 'high',
      riskScore: 83,
      techniqueId: 'T1041',
      explanation: `Outbound transfer of ${((ev.bytesTransferred ?? 0) / (1024 * 1024)).toFixed(1)} MB from ${ev.hostname} to ${ev.destIp ?? 'external host'}.`,
      recommendedAction: 'Verify business justification for bulk transfer and inspect Zeek conn.log session.',
    };
  }

  if (!match) return null;
  const tech = findTechnique(match.techniqueId);
  return {
    id: `det_rule_${ev.id}`,
    eventId: ev.id,
    endpointId: ev.endpointId,
    hostname: ev.hostname,
    engineType: 'RULE_BASED',
    threatCategory: match.category,
    riskScore: match.riskScore,
    severity: match.severity,
    confidence: 0.92,
    explanation: match.explanation,
    recommendedAction: match.recommendedAction,
    mitreTactic: tech?.tactic ?? ev.mitreTactic ?? 'Execution',
    mitreTechniqueId: tech?.id ?? ev.mitreTechniqueId ?? 'T1059',
    mitreTechniqueName: tech?.name ?? ev.mitreTechniqueName ?? 'Command and Scripting Interpreter',
    relatedEventIds: [ev.id],
    isDemo: ev.isDemo,
    detectedAtIso: new Date().toISOString(),
    orgId: 'apt-sentinel',
    createdBy: ev.createdBy,
  };
}

export async function analyzeEventWithEngines(
  ev: SecurityEventRecord,
  recentEvents: SecurityEventRecord[],
  overrideFeatures?: Partial<MlFeatureVector>,
): Promise<{
  detections: DetectionRecord[];
  mlPrediction: MlPredictionResult;
  correlatedApt?: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] };
}> {
  const recentHostEvents = recentEvents.filter(
    (item) => item.hostname === ev.hostname || (ev.sourceIp && item.sourceIp === ev.sourceIp),
  );
  const recentFailedAuthCount = recentHostEvents.filter(
    (item) => item.category === 'authentication' && /fail|denied|brute/i.test(item.action + item.summary),
  ).length;
  const recentUniquePorts = new Set(recentHostEvents.map((item) => item.destPort).filter(Boolean)).size;
  const recentLateralHops = recentHostEvents.filter((item) =>
    [445, 3389, 5985, 22].includes(item.destPort ?? 0),
  ).length;

  const features: MlFeatureVector = {
    ...extractFeaturesFromEvent(ev, {
      recentFailedAuthCount,
      recentUniquePorts: Math.max(recentUniquePorts, ev.destPort ? 2 : 1),
      recentLateralHops,
    }),
    ...overrideFeatures,
  };

  let mlPrediction: MlPredictionResult;
  let pyRuleDetections: DetectionRecord[] = [];
  try {
    const pyResult = await runPythonSecurityEngine(ev, recentEvents, features);
    mlPrediction = pyResult.mlPrediction;
    pyRuleDetections = Array.isArray(pyResult.ruleDetections) ? pyResult.ruleDetections : [];
  } catch {
    mlPrediction = await runMlInference(features);
  }
  const detections: DetectionRecord[] = [];

  // 1. Isolation Forest Anomaly Detection
  if (mlPrediction.isAnomalous) {
    const score = Math.min(99, Math.round(mlPrediction.anomalyScore * 100));
    const sev: Severity = score >= 80 ? 'critical' : score >= 70 ? 'high' : 'medium';
    const mapped = mapClassToMitre(
      mlPrediction.predictedClass !== 'benign' ? mlPrediction.predictedClass : 'c2_beacon',
    );
    detections.push({
      id: `det_if_${ev.id}`,
      eventId: ev.id,
      endpointId: ev.endpointId,
      hostname: ev.hostname,
      sourceIp: ev.sourceIp,
      destIp: ev.destIp,
      engineType: 'ML_ISOLATION_FOREST',
      threatCategory: 'Behavioral Telemetry Anomaly',
      riskScore: score,
      severity: sev,
      confidence: mlPrediction.anomalyScore,
      explanation: `Isolation Forest scored event at ${mlPrediction.anomalyScore.toFixed(3)} (threshold 0.600) on ${mlPrediction.dataset} baseline. Deviating features: ${mlPrediction.topDeviatingFeatures.join(', ') || 'multi-feature path isolation'}.`,
      recommendedAction: mapped.recommendedAction,
      mitreTactic: ev.mitreTactic ?? mapped.tactic,
      mitreTechniqueId: ev.mitreTechniqueId ?? mapped.techniqueId,
      mitreTechniqueName: ev.mitreTechniqueName ?? mapped.techniqueName,
      relatedEventIds: [ev.id],
      isDemo: ev.isDemo,
      detectedAtIso: new Date().toISOString(),
      orgId: 'apt-sentinel',
      createdBy: ev.createdBy,
    });
  }

  // 2. Random Forest Classification Detection
  if (mlPrediction.predictedClass !== 'benign' && mlPrediction.confidence >= 0.45) {
    const mapped = mapClassToMitre(mlPrediction.predictedClass);
    const riskScore = Math.min(98, Math.round(55 + mlPrediction.confidence * 42));
    const sev: Severity = riskScore >= 85 ? 'critical' : riskScore >= 72 ? 'high' : 'medium';
    detections.push({
      id: `det_rf_${ev.id}`,
      eventId: ev.id,
      endpointId: ev.endpointId,
      hostname: ev.hostname,
      sourceIp: ev.sourceIp,
      destIp: ev.destIp,
      engineType: 'ML_RANDOM_FOREST',
      threatCategory: `ML Classified: ${mlPrediction.predictedClass.replace(/_/g, ' ')}`,
      riskScore,
      severity: sev,
      confidence: mlPrediction.confidence,
      explanation: `Random Forest (${mlPrediction.dataset} model) classified telemetry as "${mlPrediction.predictedClass}" with ${(mlPrediction.confidence * 100).toFixed(1)}% probability.`,
      recommendedAction: mapped.recommendedAction,
      mitreTactic: ev.mitreTactic ?? mapped.tactic,
      mitreTechniqueId: ev.mitreTechniqueId ?? mapped.techniqueId,
      mitreTechniqueName: ev.mitreTechniqueName ?? mapped.techniqueName,
      relatedEventIds: [ev.id],
      isDemo: ev.isDemo,
      detectedAtIso: new Date().toISOString(),
      orgId: 'apt-sentinel',
      createdBy: ev.createdBy,
    });
  }

  // 3. Configurable Python Security Rule Engine + Deterministic Fallback
  for (const rDet of pyRuleDetections) {
    detections.push({
      ...rDet,
      sourceIp: rDet.sourceIp ?? ev.sourceIp,
      destIp: rDet.destIp ?? ev.destIp,
    });
  }
  const ruleDet = evaluateDeterministicRules(ev);
  if (
    ruleDet &&
    !pyRuleDetections.some((r) => r.mitreTechniqueId === ruleDet.mitreTechniqueId)
  ) {
    detections.push({
      ...ruleDet,
      sourceIp: ev.sourceIp,
      destIp: ev.destIp,
    });
  }

  // 4. Multi-Stage APT Event Correlation
  const combinedEvents = [...recentHostEvents.slice(-14), ev];
  const uniqueTactics = Array.from(
    new Set(combinedEvents.map((e) => e.mitreTactic).filter((t): t is string => Boolean(t))),
  );
  const uniqueTechniques = Array.from(
    new Set(combinedEvents.map((e) => e.mitreTechniqueId).filter((t): t is string => Boolean(t))),
  );

  let correlatedApt: { investigation: AptInvestigationRecord; steps: AptTimelineStep[] } | undefined;
  if (uniqueTactics.length >= 3) {
    const endpoints = Array.from(new Set(combinedEvents.map((e) => e.hostname)));
    const accounts = Array.from(
      new Set(combinedEvents.map((e) => e.username).filter((u): u is string => Boolean(u))),
    );
    const ips = Array.from(
      new Set(
        combinedEvents
          .flatMap((e) => [e.sourceIp, e.destIp])
          .filter((ip): ip is string => Boolean(ip)),
      ),
    );
    const confidence = Math.min(94, 48 + uniqueTactics.length * 10);
    // Do NOT label as Confirmed APT Attack without sufficient multi-stage high-confidence evidence
    const classification: AptInvestigationRecord['classification'] =
      uniqueTactics.length >= 5 && confidence >= 85 ? 'Confirmed Incident' : 'Potential APT Activity';

    const invId = `apt_${ev.hostname.replace(/[^a-zA-Z0-9_-]/g, '_')}_${Date.now()}`;
    const steps: AptTimelineStep[] = combinedEvents.slice(-8).map((item, idx) => ({
      id: `step_${idx}_${item.id}`,
      stage: item.mitreTactic ?? 'Execution',
      mitreTechniqueId: item.mitreTechniqueId ?? 'T1059',
      summary: item.summary,
      endpoint: item.hostname,
      account: item.username,
      ipAddress: item.sourceIp ?? item.destIp,
      eventTime: item.timestampIso ?? new Date().toISOString(),
      createdBy: ev.createdBy,
    }));

    detections.push({
      id: `det_corr_${ev.id}`,
      eventId: ev.id,
      endpointId: ev.endpointId,
      hostname: ev.hostname,
      sourceIp: ev.sourceIp,
      destIp: ev.destIp,
      engineType: 'CORRELATION',
      threatCategory: `${classification} (${uniqueTactics.length} Kill-Chain Stages)`,
      riskScore: Math.min(97, confidence + 5),
      severity: uniqueTactics.length >= 4 ? 'critical' : 'high',
      confidence: Number((confidence / 100).toFixed(2)),
      explanation: `Correlation engine linked ${combinedEvents.length} events across ${uniqueTactics.length} MITRE ATT&CK stages (${uniqueTactics.join(' -> ')}) involving ${endpoints.join(', ')}.`,
      recommendedAction: 'Open APT Investigation dossier, review correlated timeline, and obtain admin approval for containment.',
      mitreTactic: ev.mitreTactic ?? uniqueTactics[uniqueTactics.length - 1],
      mitreTechniqueId: ev.mitreTechniqueId ?? uniqueTechniques[uniqueTechniques.length - 1],
      mitreTechniqueName: ev.mitreTechniqueName ?? 'Multi-Stage Correlated Activity',
      relatedEventIds: combinedEvents.map((c) => c.id).slice(0, 12),
      isDemo: ev.isDemo,
      detectedAtIso: new Date().toISOString(),
      orgId: 'apt-sentinel',
      createdBy: ev.createdBy,
    });

    correlatedApt = {
      investigation: {
        id: invId,
        title: `${classification}: Multi-stage sequence on ${ev.hostname}`,
        classification,
        confidence,
        stages: uniqueTactics.slice(0, 11),
        affectedEndpoints: endpoints.slice(0, 20),
        suspiciousAccounts: accounts.slice(0, 20),
        relatedIps: ips.slice(0, 20),
        mitreTechniques: uniqueTechniques.slice(0, 20),
        evidenceSummary: `Correlated ${combinedEvents.length} telemetry events spanning ${uniqueTactics.join(', ')}. Classified as "${classification}" based on multi-stage indicator linkage.`,
        firstSuspiciousAt: combinedEvents[0]?.timestampIso ?? new Date().toISOString(),
        isDemo: ev.isDemo,
        orgId: 'apt-sentinel',
        createdBy: ev.createdBy,
      },
      steps,
    };
  }

  return { detections, mlPrediction, correlatedApt };
}
