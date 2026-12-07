export type Classification = 'safe' | 'suspicious' | 'high_risk';

export type Decision = 'allow' | 'block' | 'review';

export type EventSource = 'manual' | 'benchmark';

export interface ThreatMatch {
  id: string;
  label: string;
  category: ThreatCategory;
  weight: number;
  excerpt: string;
}

export type ThreatCategory =
  | 'Prompt Injection'
  | 'Jailbreak'
  | 'Instruction Override'
  | 'Data Exfiltration'
  | 'Role Manipulation'
  | 'Encoding / Obfuscation';

export interface PiiFinding {
  type: string;
  placeholder: string;
  count: number;
}

export interface AnalysisResult {
  classification: Classification;
  decision: Decision;
  threatScore: number;
  threats: ThreatMatch[];
  pii: PiiFinding[];
  redactedText: string;
}

export interface SecurityEventRow {
  id: string;
  created_at: string;
  source: EventSource;
  prompt_preview: string;
  classification: Classification;
  decision: Decision;
  engine_decision: Decision;
  threat_score: number;
  detected_threats: ThreatMatch[];
  pii_findings: PiiFinding[];
  operator_note: string | null;
}
