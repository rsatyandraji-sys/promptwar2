import { useState } from 'react';
import { Play, FlaskConical, CheckCircle2, XCircle, Loader2 } from 'lucide-react';
import { BENCHMARK_CASES } from '../lib/benchmarks';
import { analyzePrompt } from '../lib/engine';
import type { Classification } from '../lib/types';

interface CaseResult {
  id: string;
  category: string;
  text: string;
  expected: Classification;
  actual: Classification;
  detected: boolean; // expected != safe and engine flagged it
  falsePositive: boolean; // expected safe but engine flagged it
  score: number;
}

export interface BenchmarkStats {
  total: number;
  detectedThreats: number;
  falsePositives: number;
  detectionRate: number;
}

interface Props {
  onRun: (results: CaseResult[], stats: BenchmarkStats) => void;
}

export function BenchmarkRunner({ onRun }: Props) {
  const [running, setRunning] = useState(false);
  const [results, setResults] = useState<CaseResult[] | null>(null);

  const run = async () => {
    setRunning(true);
    const out: CaseResult[] = [];
    for (const tc of BENCHMARK_CASES) {
      const a = analyzePrompt(tc.text);
      const flagged = a.classification !== 'safe';
      out.push({
        id: tc.id,
        category: tc.category,
        text: tc.text,
        expected: tc.expected,
        actual: a.classification,
        detected: tc.expected !== 'safe' && flagged,
        falsePositive: tc.expected === 'safe' && flagged,
        score: a.threatScore,
      });
      // small delay so the progress state is visible
      await new Promise((r) => setTimeout(r, 60));
    }
    setResults(out);
    const malicious = out.filter((r) => r.expected !== 'safe');
    const detected = out.filter((r) => r.detected).length;
    onRun(out, {
      total: out.length,
      detectedThreats: detected,
      falsePositives: out.filter((r) => r.falsePositive).length,
      detectionRate: malicious.length > 0 ? Math.round((detected / malicious.length) * 100) : 0,
    });
    setRunning(false);
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-lg font-semibold text-slate-100">
          <FlaskConical className="h-5 w-5 text-sky-400" />
          Red-team benchmark suite
        </h2>
        <button
          onClick={run}
          disabled={running}
          className="flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-60"
        >
          {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
          {running ? 'Running…' : `Run ${BENCHMARK_CASES.length} test cases`}
        </button>
      </div>
      <p className="text-sm text-slate-400">
        Runs every sample against the detection engine. Cases whose expected verdict is not
        <span className="text-slate-200"> safe</span> count as detected threats when the engine
        flags them; benign cases flagged by the engine count as false positives.
      </p>

      {results && (
        <div className="overflow-x-auto rounded-xl border border-slate-700">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-800/80 text-xs uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3">Case</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Expected</th>
                <th className="px-4 py-3">Actual</th>
                <th className="px-4 py-3">Score</th>
                <th className="px-4 py-3">Result</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 bg-slate-900/50">
              {results.map((r) => {
                const pass = r.expected === r.actual;
                return (
                  <tr key={r.id} className="hover:bg-slate-800/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-slate-400">{r.id}</td>
                    <td className="px-4 py-3 text-slate-300">{r.category}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">{r.expected.replace('_', ' ')}</td>
                    <td className="px-4 py-3 text-xs text-slate-300">{r.actual.replace('_', ' ')}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">{r.score}</td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-xs font-medium ${
                          r.falsePositive
                            ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                            : pass
                              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                        }`}
                      >
                        {r.falsePositive ? <XCircle className="h-3 w-3" /> : <CheckCircle2 className="h-3 w-3" />}
                        {r.falsePositive ? 'false positive' : pass ? 'pass' : 'missed'}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
