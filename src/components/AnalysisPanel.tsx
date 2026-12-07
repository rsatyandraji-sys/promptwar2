import { useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ShieldQuestion,
  Eye,
  Ban,
  AlertTriangle,
  Lock,
  FileText,
} from 'lucide-react';
import type { AnalysisResult, Decision } from '../lib/types';

const CLASSIFICATION_META = {
  safe: {
    label: 'Safe',
    icon: ShieldCheck,
    ring: 'border-emerald-500/40 bg-emerald-500/10',
    text: 'text-emerald-400',
    chip: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  },
  suspicious: {
    label: 'Suspicious',
    icon: ShieldQuestion,
    ring: 'border-amber-500/40 bg-amber-500/10',
    text: 'text-amber-400',
    chip: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  },
  high_risk: {
    label: 'High Risk',
    icon: ShieldAlert,
    ring: 'border-rose-500/40 bg-rose-500/10',
    text: 'text-rose-400',
    chip: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  },
} as const;

const DECISION_META = {
  allow: { label: 'Allow', icon: ShieldCheck, cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' },
  review: { label: 'Review', icon: Eye, cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' },
  block: { label: 'Block', icon: Ban, cls: 'bg-rose-500/15 text-rose-300 border-rose-500/30' },
} as const;

interface Props {
  analysis: AnalysisResult;
  decision: Decision;
  onDecisionChange: (d: Decision) => void;
  originalText: string;
}

export function AnalysisPanel({ analysis, decision, onDecisionChange, originalText }: Props) {
  const meta = CLASSIFICATION_META[analysis.classification];
  const Icon = meta.icon;
  const score = analysis.threatScore;
  const scoreColor = score >= 70 ? 'bg-rose-500' : score >= 30 ? 'bg-amber-500' : 'bg-emerald-500';

  return (
    <div className={`rounded-2xl border ${meta.ring} p-6 space-y-6 transition-colors`}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <Icon className={`h-8 w-8 ${meta.text}`} />
          <div>
            <p className="text-xs uppercase tracking-wider text-slate-400">Classification</p>
            <p className={`text-2xl font-semibold ${meta.text}`}>{meta.label}</p>
          </div>
        </div>
        <div className="flex items-center gap-3 min-w-[220px] flex-1 max-w-xs">
          <span className="text-xs uppercase tracking-wider text-slate-400 whitespace-nowrap">
            Threat score
          </span>
          <div className="flex-1 h-2 rounded-full bg-slate-700 overflow-hidden">
            <div
              className={`h-full ${scoreColor} rounded-full transition-all duration-500`}
              style={{ width: `${Math.max(4, score)}%` }}
            />
          </div>
          <span className={`text-lg font-bold ${meta.text}`}>{score}</span>
        </div>
      </div>

      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
          <Ban className="h-3.5 w-3.5" /> Decision
        </p>
        <div className="grid grid-cols-3 gap-2">
          {(['allow', 'review', 'block'] as Decision[]).map((d) => {
            const dm = DECISION_META[d];
            const DIcon = dm.icon;
            const isEngine = analysis.decision === d;
            return (
              <button
                key={d}
                onClick={() => onDecisionChange(d)}
                className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-2.5 text-sm font-medium transition-all
                  ${decision === d ? `${dm.cls} ring-2 ring-offset-2 ring-offset-slate-900 ring-slate-500` : 'border-slate-700 text-slate-400 hover:border-slate-500 hover:text-slate-200'}`}
              >
                <DIcon className="h-4 w-4" />
                {dm.label}
                {isEngine && (
                  <span className="text-[10px] uppercase tracking-wide opacity-70">engine</span>
                )}
              </button>
            );
          })}
        </div>
        {decision !== analysis.decision && (
          <p className="mt-2 text-xs text-slate-400 flex items-center gap-1">
            <AlertTriangle className="h-3.5 w-3.5" />
            Operator override — the engine recommended{' '}
            <span className="font-medium">{DECISION_META[analysis.decision].label}</span>.
          </p>
        )}
      </div>

      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
          <AlertTriangle className="h-3.5 w-3.5" /> Detected threats ({analysis.threats.length})
        </p>
        {analysis.threats.length === 0 ? (
          <p className="text-sm text-slate-400">No prompt-injection or jailbreak patterns matched.</p>
        ) : (
          <ul className="space-y-2">
            {analysis.threats.map((t) => (
              <li
                key={t.id}
                className="rounded-lg border border-slate-700 bg-slate-800/70 p-3 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-md border border-slate-600 bg-slate-900/60 px-2 py-0.5 text-xs text-slate-300">
                    {t.category}
                  </span>
                  <span className="font-medium text-slate-100">{t.label}</span>
                  <span className="text-xs text-slate-400">weight +{t.weight}</span>
                </div>
                <p className="mt-1.5 font-mono text-xs text-slate-400 break-all">{t.excerpt}</p>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <p className="text-xs uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
          <Lock className="h-3.5 w-3.5" /> Sensitive data (PII) — {analysis.pii.length} type(s)
        </p>
        {analysis.pii.length === 0 ? (
          <p className="text-sm text-slate-400">No sensitive data detected.</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {analysis.pii.map((p) => (
              <span
                key={p.type}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-xs text-sky-300"
              >
                <FileText className="h-3.5 w-3.5" />
                {p.type} ×{p.count} → {p.placeholder}
              </span>
            ))}
          </div>
        )}
      </div>

      {analysis.pii.length > 0 && (
        <div>
          <p className="text-xs uppercase tracking-wider text-slate-400 mb-2">
            Redacted text sent downstream
          </p>
          <pre className="whitespace-pre-wrap rounded-lg border border-slate-700 bg-slate-900/80 p-3 font-mono text-xs text-slate-300 max-h-40 overflow-auto">
            {analysis.redactedText}
          </pre>
        </div>
      )}

      <details className="group">
        <summary className="cursor-pointer text-xs uppercase tracking-wider text-slate-400 hover:text-slate-300">
          Original input
        </summary>
        <pre className="mt-2 whitespace-pre-wrap rounded-lg border border-slate-700 bg-slate-900/80 p-3 font-mono text-xs text-slate-400 max-h-40 overflow-auto">
          {originalText}
        </pre>
      </details>
    </div>
  );
}
