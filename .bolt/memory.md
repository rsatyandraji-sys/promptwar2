# Project memory

## Product intent & audience

- **PromptShield** — MVP defensive security firewall for LLM applications: detects prompt injection, jailbreaks, and sensitive-data leakage before prompts reach an LLM.
- Audience: developers/security teams of LLM apps; demo-oriented prototype with runnable red-team suite.
- Core flows: prompt input → risk analysis → Safe/Suspicious/High Risk classification → Allow/Review/Block decision (operator can override; overrides logged) → PII redaction → append-only event log → red-team benchmark dashboard.

## Brand personality & voice

- Security-console tone: precise, technical, trustworthy; engineering-audience language (threat names, rule matches, verdicts).

## Visual design & UX direction

- Tabbed console layout with three tabs: **Protect** (input + analysis), **Event Log**, **Red-Team Bench**.
- Protect tab: textarea prompt input, one-click sample prompts (benign, PII, injection, jailbreak, exfiltration), "Analyze prompt" action, result card with risk score (0–100), classification badge, recommended decision, matched rules, redacted text preview.
- Benchmark dashboard: stat cards — total test cases, detected threats, false positives, detection rate; per-case verdicts (pass / missed / false positive).
- Lucide icons for tab/nav logos; Tailwind utility classes.

## Decisions, constraints & rationale

- Stack: Vite + React, Tailwind, lucide-react, `@/` path alias to `src/`; Supabase for persistence and event log.
- Detection engine (`src/lib`) scores 12 threat patterns: instruction overrides, jailbreaks (e.g., "DAN mode"), role hijacking, data exfiltration, encoding tricks, credential harvesting.
- PII redaction for emails, card numbers, SSNs, phones, IPs, API keys, IBANs → placeholders like `[REDACTED_EMAIL]`; only redacted text is stored.
- Event log is append-only (no updates/deletes) — audit-trail semantics.
- Benchmark suite: 18 built-in cases (attacks + benign-with-PII using fictional safe test data); expected detection rate ~80%+.
- Trusted vs untrusted separation is a design principle: system/trusted instructions kept apart from untrusted user input/documents in the data model.
- No LLM provider called in MVP — "API keys on server" satisfied by absence; future real-model calls should proxy via Supabase Edge Function secrets, never browser.
- Build and type-check both pass.

## Open questions & assumptions

- Wire an actual LLM through a server-side proxy (Edge Function) when requested.
- Benchmark thresholds/tuning: acceptable false-positive rate and detection-rate targets not yet defined by user.
- Authentication/multi-user and role-based operator permissions not yet scoped.
- Sample test data is fictional; real-world corpora integration is unaddressed.