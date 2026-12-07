import type { MitreTechnique } from '../src/types/soc.ts';

export const APT_STAGES = [
  'Initial Access',
  'Execution',
  'Persistence',
  'Privilege Escalation',
  'Defense Evasion',
  'Credential Access',
  'Discovery',
  'Lateral Movement',
  'Collection',
  'Command and Control',
  'Exfiltration',
] as const;

export const MITRE_TECHNIQUES: MitreTechnique[] = [
  {
    id: 'T1190',
    name: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    description: 'Adversaries exploit vulnerabilities in internet-facing web or network services.',
    detectionCriteria: 'Suricata HTTP/API exploit signatures or abnormal edge service child processes.',
  },
  {
    id: 'T1078',
    name: 'Valid Accounts',
    tactic: 'Initial Access',
    description: 'Use of stolen or anomalous legitimate credentials to gain initial foothold.',
    detectionCriteria: 'Off-hours authentication from unusual source IPs or impossible-travel patterns.',
  },
  {
    id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tactic: 'Execution',
    description: 'Abuse of PowerShell, Bash, Python, or cmd.exe for payload execution.',
    detectionCriteria: 'High-entropy encoded commands, hidden flags, or unexpected parent-child shell spawns.',
  },
  {
    id: 'T1053',
    name: 'Scheduled Task/Job',
    tactic: 'Persistence',
    description: 'Creation of cron jobs, systemd timers, or Windows Scheduled Tasks to persist.',
    detectionCriteria: 'Wazuh FIM / auditd modifications to /etc/cron* or schtasks.exe executions.',
  },
  {
    id: 'T1543',
    name: 'Create or Modify System Process',
    tactic: 'Persistence',
    description: 'Installing malicious Windows services or Linux systemd units.',
    detectionCriteria: 'New service binary registered outside package manager baselines.',
  },
  {
    id: 'T1548',
    name: 'Abuse Elevation Control Mechanism',
    tactic: 'Privilege Escalation',
    description: 'Bypassing UAC, sudoers abuse, or SUID binary exploitation.',
    detectionCriteria: 'Unauthorized sudo escalation, UAC bypass registry edits, or unexpected root shells.',
  },
  {
    id: 'T1068',
    name: 'Exploitation for Privilege Escalation',
    tactic: 'Privilege Escalation',
    description: 'Kernel or local service exploit to elevate from standard user to SYSTEM/root.',
    detectionCriteria: 'Process UID transition from unprivileged to 0 without standard auth sequence.',
  },
  {
    id: 'T1070',
    name: 'Indicator Removal',
    tactic: 'Defense Evasion',
    description: 'Clearing Windows Event Logs, bash history, or timestomping artifacts.',
    detectionCriteria: 'wevtutil cl, truncate /var/log/auth.log, or sudden audit log gap.',
  },
  {
    id: 'T1027',
    name: 'Obfuscated Files or Information',
    tactic: 'Defense Evasion',
    description: 'Base64 encoding, packed binaries, or encrypted stagers to evade signatures.',
    detectionCriteria: 'Command line Shannon entropy > 4.5 or base64 decode piped to interpreter.',
  },
  {
    id: 'T1110',
    name: 'Brute Force',
    tactic: 'Credential Access',
    description: 'Automated password guessing or credential stuffing against SSH/RDP/IAM.',
    detectionCriteria: 'High login frequency per minute paired with failed authentication ratio > 0.6.',
  },
  {
    id: 'T1003',
    name: 'OS Credential Dumping',
    tactic: 'Credential Access',
    description: 'Extracting LSASS memory, SAM hives, or /etc/shadow hashes.',
    detectionCriteria: 'Access to lsass.exe memory handle or procdump/mimikatz behavioral indicators.',
  },
  {
    id: 'T1046',
    name: 'Network Service Discovery',
    tactic: 'Discovery',
    description: 'Port scanning and service enumeration across internal subnets.',
    detectionCriteria: 'Zeek/Suricata high unique destination port count from single internal host.',
  },
  {
    id: 'T1082',
    name: 'System Information Discovery',
    tactic: 'Discovery',
    description: 'Enumerating OS build, domain membership, and local network configuration.',
    detectionCriteria: 'Rapid sequence of whoami, uname, ipconfig, and net user reconnaissance.',
  },
  {
    id: 'T1021',
    name: 'Remote Services',
    tactic: 'Lateral Movement',
    description: 'Moving laterally via SMB, WinRM, RDP, or SSH using harvested credentials.',
    detectionCriteria: 'East-west port 445/3389/22/5985 spikes from non-administrative workstations.',
  },
  {
    id: 'T1560',
    name: 'Archive Collected Data',
    tactic: 'Collection',
    description: 'Compressing and staging sensitive directories prior to exfiltration.',
    detectionCriteria: 'Large tar/zip/7z archive creation in temporary staging paths.',
  },
  {
    id: 'T1071',
    name: 'Application Layer Protocol',
    tactic: 'Command and Control',
    description: 'HTTPS or DNS tunneling C2 beaconing to external infrastructure.',
    detectionCriteria: 'Periodic beacon intervals, elevated DNS NXDOMAIN ratio, or rare JA3/SNI.',
  },
  {
    id: 'T1041',
    name: 'Exfiltration Over C2 Channel',
    tactic: 'Exfiltration',
    description: 'Outbound bulk data transfer over established command-and-control channel.',
    detectionCriteria: 'Outbound bytes log10 > 6.5 to uncategorized external IP during off-hours.',
  },
];

export function findTechnique(id?: string): MitreTechnique | undefined {
  if (!id) return undefined;
  return MITRE_TECHNIQUES.find((t) => t.id === id);
}
