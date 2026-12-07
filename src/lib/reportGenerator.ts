import { jsPDF } from 'jspdf';
import type {
  AptInvestigationRecord,
  DetectionRecord,
  EndpointRecord,
  IncidentRecord,
  SecurityEventRecord,
} from '../types/soc.ts';

export interface ReportPayload {
  cadence: 'Daily' | 'Weekly' | 'Monthly';
  reportType?: string;
  generatedBy: string;
  endpoints: EndpointRecord[];
  events: SecurityEventRecord[];
  detections: DetectionRecord[];
  investigations: AptInvestigationRecord[];
  incidents: IncidentRecord[];
}

export function generateSecurityPdfReport(data: ReportPayload): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 44;
  let y = 52;

  const ensureSpace = (needed: number) => {
    if (y + needed > 780) {
      doc.addPage();
      y = 52;
    }
  };

  // Header Banner
  doc.setFillColor(11, 17, 32);
  doc.rect(0, 0, pageWidth, 88, 'F');
  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text(`APT SENTINEL — ${data.reportType || 'Security Operations Report'}`, margin, 40);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Type: ${data.reportType || `${data.cadence} Executive Brief`}  |  Cadence: ${data.cadence}  |  Generated: ${new Date().toISOString()}  |  Author: ${data.generatedBy}`,
    margin,
    62,
  );

  y = 114;
  doc.setTextColor(15, 23, 42);

  // Section 1: Executive Summary
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text('1. Executive Summary & Detection Statistics', margin, y);
  y += 18;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);

  const activeEp = data.endpoints.filter((e) => e.status === 'active').length;
  const offlineEp = data.endpoints.filter((e) => e.status === 'offline').length;
  const isolatedEp = data.endpoints.filter((e) => e.status === 'isolated').length;
  const critAlerts = data.detections.filter((d) => d.severity === 'critical').length;
  const highAlerts = data.detections.filter((d) => d.severity === 'high').length;
  const openIncidents = data.incidents.filter((i) => !['Resolved', 'False Positive'].includes(i.status)).length;
  const demoEventsCount = data.events.filter((e) => e.isDemo).length;

  const summaryLines = [
    `Monitored Endpoints: ${data.endpoints.length} total (${activeEp} active, ${offlineEp} offline, ${isolatedEp} isolated)`,
    `Security Events Analyzed: ${data.events.length} total (${demoEventsCount} labeled DEMO DATA, ${data.events.length - demoEventsCount} live telemetry)`,
    `Threat Detections: ${data.detections.length} total (${critAlerts} Critical, ${highAlerts} High)`,
    `APT Investigation Dossiers: ${data.investigations.length} correlated multi-stage sequences`,
    `Incident Response Queue: ${data.incidents.length} total (${openIncidents} open / active)`,
  ];

  for (const line of summaryLines) {
    doc.text(`• ${line}`, margin + 6, y);
    y += 15;
  }

  // Section 2: Affected Endpoints
  y += 12;
  ensureSpace(90);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text('2. Monitored Endpoint Inventory', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  if (data.endpoints.length === 0) {
    doc.text('No endpoints registered.', margin + 6, y);
    y += 14;
  } else {
    for (const ep of data.endpoints.slice(0, 12)) {
      ensureSpace(16);
      doc.text(
        `${ep.hostname} (${ep.ipAddress}) — ${ep.os} · Status: ${ep.status.toUpperCase()} · Health: ${ep.healthScore}%`,
        margin + 6,
        y,
      );
      y += 14;
    }
  }

  // Section 3: MITRE ATT&CK Mapping & Detections
  y += 12;
  ensureSpace(90);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text('3. Threat Detections & MITRE ATT&CK Mapping', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  if (data.detections.length === 0) {
    doc.text('No threat detections recorded in this reporting window.', margin + 6, y);
    y += 14;
  } else {
    for (const det of data.detections.slice(0, 12)) {
      ensureSpace(34);
      const demoTag = det.isDemo ? ' [DEMO DATA]' : '';
      doc.setFont('helvetica', 'bold');
      doc.text(
        `[${det.severity.toUpperCase()}] ${det.threatCategory}${demoTag} — ${det.mitreTechniqueId || 'N/A'} (${det.mitreTactic || 'Unmapped'})`,
        margin + 6,
        y,
      );
      y += 13;
      doc.setFont('helvetica', 'normal');
      const wrapped = doc.splitTextToSize(
        `Host: ${det.hostname} | Engine: ${det.engineType} | Risk: ${det.riskScore}/100 | ${det.explanation}`,
        pageWidth - margin * 2 - 12,
      );
      doc.text(wrapped, margin + 10, y);
      y += wrapped.length * 12 + 4;
    }
  }

  // Section 4: APT Attack Timeline & Investigation Findings
  y += 10;
  ensureSpace(90);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text('4. APT Correlation & Investigation Findings', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  if (data.investigations.length === 0) {
    doc.text('No multi-stage APT correlations detected.', margin + 6, y);
    y += 14;
  } else {
    for (const inv of data.investigations.slice(0, 6)) {
      ensureSpace(44);
      doc.setFont('helvetica', 'bold');
      doc.text(
        `${inv.title} (${inv.classification} · Confidence: ${inv.confidence}%)${inv.isDemo ? ' [DEMO DATA]' : ''}`,
        margin + 6,
        y,
      );
      y += 13;
      doc.setFont('helvetica', 'normal');
      const wrapped = doc.splitTextToSize(
        `Stages: ${inv.stages.join(' -> ')} | Techniques: ${(inv.mitreTechniques || []).join(', ')} | ${inv.evidenceSummary}`,
        pageWidth - margin * 2 - 12,
      );
      doc.text(wrapped, margin + 10, y);
      y += wrapped.length * 12 + 6;
    }
  }

  // Section 5: Incident Response & Recommendations
  y += 10;
  ensureSpace(100);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(13);
  doc.text('5. Incident Response Actions & Recommendations', margin, y);
  y += 16;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  for (const inc of data.incidents.slice(0, 8)) {
    ensureSpace(28);
    doc.text(
      `• [${inc.status}] ${inc.title} (${inc.severity.toUpperCase()}) — Assignee: ${inc.assignedToName || 'Unassigned'}${inc.containmentAction ? ` · Action: ${inc.containmentAction}` : ''}`,
      margin + 6,
      y,
    );
    y += 14;
  }

  y += 10;
  ensureSpace(75);
  const recs = [
    '1. Require MFA and adaptive rate limiting on bastion SSH/VPN gateways (mitigates T1110 & T1078).',
    '2. Enforce PowerShell Constrained Language Mode and Wazuh ScriptBlock auditing (mitigates T1059).',
    '3. Segment east-west SMB/WinRM access between finance workstations and domain controllers (mitigates T1021).',
    '4. Connect live Wazuh, Suricata, Zeek, and OpenCTI feeds in Settings for continuous production coverage.',
  ];
  for (const r of recs) {
    doc.text(r, margin + 6, y);
    y += 14;
  }

  const slug = (data.reportType || `${data.cadence}-Report`).replace(/[^a-zA-Z0-9]+/g, '-');
  doc.save(`APT-Sentinel-${slug}-${new Date().toISOString().slice(0, 10)}.pdf`);
}
