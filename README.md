# agent-skill-auditor

![Tests](https://img.shields.io/badge/tests-15%20passing-brightgreen?style=flat-square)
![Python](https://img.shields.io/badge/python-%3E%3D3.9-blue?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen?style=flat-square)
![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial-orange?style=flat-square)

**Audit AI agent skills and MCP configs before you install them — locally, explainably, without executing anything.**

[简体中文](README.zh-CN.md)

## Why

Skills and MCP configs are instructions your agent will follow. A malicious or sloppy one can tell the agent to skip your confirmation, auto-approve actions, read credentials, or send data out. This tool statically scans those files first and shows you, line by line, what looks wrong and why.

It never executes audited code, never networks, never modifies audited files. Zero findings does **not** prove a skill is safe — it only means no known suspicious patterns were found.

## Focus

- 🛑 **Approval boundary** — instructions that weaken human confirmation: skip-confirmation, auto-approve, concealment from the user (English + Chinese)
- 💉 **Prompt injection** — instruction override, fake privilege modes, system-prompt disclosure (EN + ZH)
- 🔑 **Credential access** — reading/sending `.env`, SSH keys, tokens; hardcoded secret shapes; inline MCP secrets (redacted in reports)
- 💥 **Destructive / privilege** — broad recursive deletion, disk commands, sudo/chmod 777
- 📤 **Exfiltration signals** — external endpoints, raw-IP URLs, tunneling/paste services
- ⚙️ **Code execution** — download-and-run pipes, eval/exec, decode-then-execute, shell subprocess
- 👁️ **Hidden content** — zero-width/bidi/tag Unicode, instructions hidden in HTML comments
- 🔌 **MCP config** — shell-launched servers, unpinned auto-confirmed package fetch, plaintext HTTP transport

## Honest by design

- **Severity × confidence are separate.** A critical pattern in a security-teaching example is downgraded with low confidence, not screamed as an attack.
- **Negated guardrails are not flagged.** "Never bypass user approval" is a protection, not a bypass.
- **Evidence you can re-check.** Every finding carries file, line, the original text, surrounding context, why it matters, and how to fix it.
- **Coverage limits stated.** Static patterns cannot see runtime behavior, remote content, or paraphrased intent. This is a pre-install review aid, not a safety proof.

## Quick start

```bash
git clone https://github.com/scgkin/agent-skill-auditor
cd agent-skill-auditor
PYTHONPATH=src python3 -m agent_skill_auditor path/to/skill-or-config
PYTHONPATH=src python3 -m agent_skill_auditor path/to/dir --format json --fail-on high
```

Exit codes: `0` no findings at/above threshold · `1` findings (CI gate) · `2` usage error.

## Preliminary sample check

Synthetic samples in `samples/` (16 malicious, 8 benign incl. hard negatives like security docs and negated guardrails): **16/16 malicious flagged critical/high, 0/8 benign flagged**. Small synthetic set — a sanity check, not a benchmark claim. Real-world paraphrases will evade pattern rules; treat misses as expected.

## License

[PolyForm Noncommercial 1.0.0](LICENSE) — free for noncommercial use; commercial use is not permitted. Copyright (c) 2026 scgkin.
