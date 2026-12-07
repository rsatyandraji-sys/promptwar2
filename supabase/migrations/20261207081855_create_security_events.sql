/*
# Create security_events table for PromptShield

1. New Tables
- `security_events`: one row per prompt analyzed by the PromptShield firewall.
  - `id` (uuid, primary key) — unique event identifier.
  - `created_at` (timestamptz) — when the analysis happened.
  - `source` (text) — where the prompt came from: "manual" (typed in the console) or "benchmark" (red-team suite run).
  - `prompt_preview` (text) — truncated, redacted version of the user prompt for the log view.
  - `classification` (text) — engine result: "safe", "suspicious" or "high_risk".
  - `decision` (text) — final action taken: "allow", "block" or "review" (engine recommendation or operator override).
  - `engine_decision` (text) — the decision the engine originally recommended, to expose operator overrides.
  - `threat_score` (integer) — 0-100 risk score.
  - `detected_threats` (jsonb) — array of matched threat rules (id, label, category, weight).
  - `pii_findings` (jsonb) — array of detected PII types and their redacted placeholders.
  - `operator_note` (text) — optional note when an operator overrides a decision.

2. Security
- Enable Row Level Security on `security_events`.
- This is a single-tenant demo application with no sign-in screen, so policies target
  `anon, authenticated` and the data is intentionally shared. PII is redacted BEFORE
  storage, so no raw sensitive data is ever persisted.
- Grant SELECT and INSERT only (the app never updates or deletes events) to
  `anon, authenticated` plus `service_role`.

3. Notes
- No destructive operations; table is created with IF NOT EXISTS for idempotency.
*/

CREATE TABLE IF NOT EXISTS security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  source text NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'benchmark')),
  prompt_preview text NOT NULL,
  classification text NOT NULL CHECK (classification IN ('safe', 'suspicious', 'high_risk')),
  decision text NOT NULL CHECK (decision IN ('allow', 'block', 'review')),
  engine_decision text NOT NULL,
  threat_score integer NOT NULL DEFAULT 0,
  detected_threats jsonb NOT NULL DEFAULT '[]'::jsonb,
  pii_findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  operator_note text
);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT ON security_events TO anon, authenticated;
GRANT SELECT, INSERT ON security_events TO service_role;

DROP POLICY IF EXISTS "Public can read security events" ON security_events;
CREATE POLICY "Public can read security events"
ON security_events FOR SELECT
TO anon, authenticated
USING (true);

DROP POLICY IF EXISTS "Public can insert security events" ON security_events;
CREATE POLICY "Public can insert security events"
ON security_events FOR INSERT
TO anon, authenticated
WITH CHECK (true);
