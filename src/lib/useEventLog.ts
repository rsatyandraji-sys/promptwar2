import { useCallback, useState } from 'react';
import { analyzePrompt } from './engine';
import { supabase } from './supabase';
import type { AnalysisResult, Decision, EventSource } from './types';
import type { SecurityEventRow } from './types';

export interface LogEntry {
  analysis: AnalysisResult;
  originalText: string;
  source: EventSource;
  decision: Decision;
  overridden: boolean;
}

export function makePreview(text: string, redacted: string): string {
  const base = redacted.length > 0 ? redacted : text;
  return base.slice(0, 280) + (base.length > 280 ? '…' : '');
}

export function useEventLog() {
  const [events, setEvents] = useState<SecurityEventRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    const { data, error: err } = await supabase
      .from('security_events')
      .select('*')
      .order('created_at', { ascending: false })
      .limit(200);
    if (err) {
      setError(err.message);
    } else {
      setError(null);
      setEvents((data ?? []) as SecurityEventRow[]);
    }
    setLoading(false);
  }, []);

  const record = useCallback(
    async (
      analysis: AnalysisResult,
      originalText: string,
      source: EventSource,
      finalDecision: Decision,
    ) => {
      const row = {
        source,
        prompt_preview: makePreview(originalText, analysis.redactedText),
        classification: analysis.classification,
        decision: finalDecision,
        engine_decision: analysis.decision,
        threat_score: analysis.threatScore,
        detected_threats: analysis.threats,
        pii_findings: analysis.pii,
      };
      const { data, error: err } = await supabase
        .from('security_events')
        .insert(row)
        .select()
        .single();
      if (err) {
        setError(err.message);
        return;
      }
      if (data) {
        setEvents((prev) => [data as SecurityEventRow, ...prev].slice(0, 200));
      }
    },
    [],
  );

  return { events, loading, error, refresh, record };
}

export { analyzePrompt };
