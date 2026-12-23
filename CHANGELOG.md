# Changelog

## 0.1.0
- Initial release: local zero-dependency static audit for AI agent skills / MCP configs.
- Approval-boundary focus (skip-confirmation / auto-approve / concealment, EN+ZH), prompt-injection, credential, destructive, exfiltration, code-execution, hidden-Unicode and MCP-config rules.
- Severity x confidence separated; negation guardrails and discussion context downgraded, not flagged as attacks; line-level evidence with context.
- Never executes audited code, never networks. Zero findings is not a safety guarantee.
- Preliminary sample check (synthetic, small): 16/16 malicious samples flagged critical/high, 0/8 benign flagged. Not a benchmark claim.
