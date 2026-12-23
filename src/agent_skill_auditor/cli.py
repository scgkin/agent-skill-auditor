"""CLI: exit 1 when findings at/above --fail-on (default high), else 0; 2 on usage error."""
import argparse, sys
from pathlib import Path
from .scanner import scan_path
from .report import render_text, render_json
from .rules import SEVERITY_ORDER

def main(argv=None):
    ap=argparse.ArgumentParser(prog="agent-skill-auditor",
        description="Locally audit AI agent skills / MCP configs before installing. Never executes audited code.")
    ap.add_argument("path",help="file or directory to scan")
    ap.add_argument("--format",choices=("text","json"),default="text")
    ap.add_argument("--fail-on",choices=tuple(SEVERITY_ORDER),default="high")
    a=ap.parse_args(argv)
    if not Path(a.path).exists():
        print(f"error: path not found: {a.path}",file=sys.stderr); return 2
    findings,scanned=scan_path(a.path)
    print(render_json(findings,scanned) if a.format=="json" else render_text(findings,scanned))
    threshold=SEVERITY_ORDER[a.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity]<=threshold for f in findings) else 0

if __name__=="__main__":
    raise SystemExit(main())
