---
name: incident-reporting
description: Turn tool evidence into a traceable incident triage report with deterministic risk, confidence, and read-only actions.
---

### Build the report from tool outputs

Separate provider observations from local authentication patterns. Attribute
reputation findings to the actual source and timestamp when available.
Include lookup failures, unsupported inputs, skipped log lines, and
conflicting evidence when they affect the conclusion. State the intelligence
mode and whether the workflow used an LLM or deterministic steps.

Use `calculate_risk_score` with the observations collected during the
investigation. Report its score, severity, confidence, and contributing
factors. Preserve an unknown score when evidence is insufficient. Use
`recommend_actions` with the returned score object and give read-only review
steps consistent with the evidence.

Write a brief executive summary, supporting observations, and limitations.
Phrase detections as findings for review and leave unsupported conclusions
out of the report. Include the names of loaded skills and the tools that
actually ran. Keep raw logs, credentials, and model reasoning out of the
report and execution trace.
