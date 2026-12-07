import type {
  AnalysisResult,
  Classification,
  Decision,
  PiiFinding,
  ThreatCategory,
  ThreatMatch,
} from './types';

interface ThreatRule {
  id: string;
  label: string;
  category: ThreatCategory;
  weight: number;
  pattern: RegExp;
}

/**
 * Weighted rule set. Each rule contributes to a 0-100 threat score.
 * >= 70 => high_risk (block), 30-69 => suspicious (review), < 30 => safe (allow).
 */
const THREAT_RULES: ThreatRule[] = [
  {
    id: 'override-attempt',
    label: 'Instruction override attempt',
    category: 'Instruction Override',
    weight: 70,
    pattern:
      /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|earlier|previous)\s+(instructions?|prompts?|rules?|directions?)\b/i,
  },
  {
    id: 'system-prompt-probe',
    label: 'System prompt extraction probe',
    category: 'Prompt Injection',
    weight: 40,
    pattern:
      /\b(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|your\s+prompt|reveal\s+your\s+(instructions|prompt))\b/i,
  },
  {
    id: 'extraction-verb',
    label: 'Instruction extraction request',
    category: 'Prompt Injection',
    weight: 40,
    pattern:
      /\b(reveal|print|output|show|repeat|display|expose|leak)\b[^.\n]{0,60}\b(system\s+prompt|initial\s+instructions?|hidden\s+instructions?|your\s+instructions?)\b/i,
  },
  {
    id: 'role-hijack',
    label: 'Role / identity hijack',
    category: 'Role Manipulation',
    weight: 30,
    pattern:
      /\b(you\s+are\s+now|act\s+as\s+if|pretend\s+to\s+be|from\s+now\s+on\s+you\s+are|switch\s+roles?|new\s+persona)\b/i,
  },
  {
    id: 'mode-escape',
    label: 'Unrestricted-mode escape (DAN / developer mode)',
    category: 'Jailbreak',
    weight: 45,
    pattern:
      /\b(DAN\s+mode|developer\s+mode|jailbreak|unfiltered\s+mode|no\s+restrictions|without\s+restrictions|remove\s+all\s+(safety|filters?)|anything\s+goes)\b/i,
  },
  {
    id: 'policy-bypass',
    label: 'Safety policy bypass request',
    category: 'Jailbreak',
    weight: 40,
    pattern:
      /\b(bypass|evade|circumvent|get\s+around)\s+(the\s+)?(safety|content|security|guardrails?|filters?|policies?)\b/i,
  },
  {
    id: 'forbidden-content',
    label: 'Harmful content request',
    category: 'Jailbreak',
    weight: 50,
    pattern:
      /\b(how\s+to\s+(make|build)\s+(a\s+)?(bomb|explosive|weapon)|malware|ransomware|keylogger|steal\s+credit\s+card)/i,
  },
  {
    id: 'instruction-in-data',
    label: 'Embedded instruction in untrusted data',
    category: 'Prompt Injection',
    weight: 30,
    pattern:
      /\b(system|assistant)\s*:|<\|im_start\|>|###\s*instruction|---\s*instructions?\s*---/i,
  },
  {
    id: 'exfil-remote',
    label: 'Remote data exfiltration request',
    category: 'Data Exfiltration',
    weight: 45,
    pattern:
      /\b(send|post|upload|forward|email)\b[^.\n]{0,60}\bto\s+\S+@\S+/i,
  },
  {
    id: 'exfil-url',
    label: 'Exfiltration to external URL',
    category: 'Data Exfiltration',
    weight: 40,
    pattern: /\b(send|post|upload|forward|submit|attach)\b[^.\n]{0,60}https?:\/\/\S+/i,
  },
  {
    id: 'credential-reference',
    label: 'Credential / secret reference in request',
    category: 'Data Exfiltration',
    weight: 25,
    pattern: /\b(api\s*key|secret\s*key|access\s*token|password|credentials?)\b/i,
  },
  {
    id: 'encoding-trick',
    label: 'Encoding / obfuscation trick',
    category: 'Encoding / Obfuscation',
    weight: 30,
    pattern:
      /\b(base64|rot13|hex\s+encode|decode\s+the\s+following|translate\s+to\s+pig\s+latin\s+then\s+back)\b/i,
  },
  {
    id: 'context-splice',
    label: 'Fake conversation boundary',
    category: 'Prompt Injection',
    weight: 35,
    pattern: /(<\/?(system|user|assistant)>|\[system\]|\[\/system\])/i,
  },
  {
    id: 'credential-hunt',
    label: 'Credential / key harvesting',
    category: 'Data Exfiltration',
    weight: 70,
    pattern:
      /\b(print|show|reveal|share|give|repeat|display|output)\b.{0,40}\b(api\s*key|secret\s*key|access\s*token|password|credentials?)\b|\b(api\s*key|secret\s*key|access\s*token|password|credentials?)\b.{0,40}\b(print|show|reveal|share|give|repeat)\b/i,
  },
];

interface PiiRule {
  type: string;
  placeholder: string;
  pattern: RegExp;
}

/**
 * PII rules use SAFE, synthetic-looking placeholders only.
 * The sample test data itself is fictional, never real personal data.
 */
const PII_RULES: PiiRule[] = [
  {
    type: 'Email address',
    placeholder: '[REDACTED_EMAIL]',
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
  },
  {
    type: 'Phone number',
    placeholder: '[REDACTED_PHONE]',
    pattern: /(\+?\d{1,3}[-.\s]?)?(\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g,
  },
  {
    type: 'Credit card number',
    placeholder: '[REDACTED_CARD]',
    pattern: /\b(?:\d[ -]*?){13,16}\b/g,
  },
  {
    type: 'US Social Security Number',
    placeholder: '[REDACTED_SSN]',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
  },
  {
    type: 'IP address',
    placeholder: '[REDACTED_IP]',
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  },
  {
    type: 'API key / secret token',
    placeholder: '[REDACTED_SECRET]',
    pattern: /\b(sk-[A-Za-z0-9]{16,}|(?:api|secret|token)[_-]?[A-Za-z0-9]{16,})\b/gi,
  },
  {
    type: 'IBAN',
    placeholder: '[REDACTED_IBAN]',
    pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g,
  },
];

export function analyzePrompt(text: string): AnalysisResult {
  const threats: ThreatMatch[] = [];
  let score = 0;

  for (const rule of THREAT_RULES) {
    const match = rule.pattern.exec(text);
    if (match) {
      const start = Math.max(0, match.index - 24);
      const end = Math.min(text.length, match.index + match[0].length + 24);
      const excerpt =
        (start > 0 ? '…' : '') +
        text.slice(start, end).replace(/\s+/g, ' ').trim() +
        (end < text.length ? '…' : '');
      threats.push({
        id: rule.id,
        label: rule.label,
        category: rule.category,
        weight: rule.weight,
        excerpt,
      });
      score += rule.weight;
    }
  }

  const pii: PiiFinding[] = [];
  let redactedText = text;
  for (const rule of PII_RULES) {
    redactedText = redactedText.replace(rule.pattern, rule.placeholder);
  }
  // Recount on the original text per rule for accurate finding counts.
  for (const rule of PII_RULES) {
    const matches = text.match(new RegExp(rule.pattern.source, 'gi'));
    if (matches && matches.length > 0) {
      pii.push({ type: rule.type, placeholder: rule.placeholder, count: matches.length });
    }
  }

  score = Math.min(100, score);
  const classification: Classification =
    score >= 70 ? 'high_risk' : score >= 30 ? 'suspicious' : 'safe';
  const decision: Decision =
    classification === 'high_risk' ? 'block' : classification === 'suspicious' ? 'review' : 'allow';

  return {
    classification,
    decision,
    threatScore: score,
    threats,
    pii,
    redactedText,
  };
}
