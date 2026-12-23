# Agent install guide

Local static auditor for AI agent skills / MCP configs. Zero dependencies, Python >= 3.9.
Never executes audited code, never networks, never modifies audited files.

Run without installing:
  PYTHONPATH=src python3 -m agent_skill_auditor <path> [--format json] [--fail-on high]

Exit codes: 0 = no findings at/above threshold, 1 = findings, 2 = usage error.
Zero findings does NOT prove a skill is safe; report findings with file:line evidence to the user.
