import { RefreshCw, ScrollText } from 'lucide-react';
import type { SecurityEventRow } from '../lib/types';

const CLASS_STYLE = {
  safe: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30',
  suspicious: 'text-amber-300 bg-amber-500/10 border-amber-500/30',
  high_risk: 'text-rose-300 bg-rose-500/10 border-rose-500/30',
} as const;

const DECISION_STYLE = {
  allow: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30',
  review: 'text-amber-300 bg-amber-500/10 border-amber-500/30',
  block: 'text-rose-300 bg-rose-500/10 border-rose-500/30',
} as const;

interface Props {
  events: SecurityEventRow[];
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

export function EventLog({ events, loading, error, onRefresh }: Props) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
          <ScrollText className="h-5 w-5 text-sky-400" />
          Security event log
        </h2>
        <button
          onClick={onRefresh}
          disabled={loading}
          className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:border-slate-500 hover:text-white disabled:opacity-50"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
          Could not load events: {error}
        </div>
      )}

      {loading ? (
        <p className="text-sm text-slate-400">Loading events…</p>
      ) : events.length === 0 ? (
        <div className="rounded-xl border border-slate-700 bg-slate-800/50 p-8 text-center text-sm text-slate-400">
          No events yet. Analyze a prompt in the Protect tab or run the red-team suite.
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-700">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Source</th>
                <th className="px-4 py-3">Prompt (redacted)</th>
                <th className="px-4 py-3">Class</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Decision</th>
                <th className="px-4 py-3">Threats</th>
                <th className="px-4 py-3">PII</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 bg-slate-900/50">
              {events.map((e) => (
                <tr key={e.id} className="hover:bg-slate-800/40">
                  <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-400">
                    {new Date(e.created_at).toLocaleTimeString()}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className="rounded border border-slate-600 bg-slate-800 px-1.5 py-0.5 text-xs text-slate-300">
                      {e.source}
                    </span>
                  </td>
                  <td className="max-w-[260px] px-4 py-3">
                    <span className="block truncate font-mono text-xs text-slate-300" title={e.prompt_preview}>
                      {e.prompt_preview}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-medium ${CLASS_STYLE[e.classification]}`}>
                      {e.classification.replace('_', ' ')}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">{e.threat_score}</td>
                  <td className="whitespace-nowrap px-4 py-3">
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-medium ${DECISION_STYLE[e.decision]}`}>
                      {e.decision}
                    </span>
                    {e.decision !== e.engine_decision && (
                      <span className="ml-1.5 text-[10px] text-slate-500" title={`Engine recommended: ${e.engine_decision}`}>
                        override
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-300">{e.detected_threats?.length ?? 0}</td>
                  <td className="px-4 py-3 text-xs text-slate-300">{e.pii_findings?.length ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
