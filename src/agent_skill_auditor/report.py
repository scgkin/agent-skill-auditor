"""Report rendering: text and JSON."""
import json
from collections import Counter

def summarize(findings):
    c=Counter(f.severity for f in findings)
    return {k:c.get(k,0) for k in ("critical","high","medium","low")}

def render_text(findings, scanned):
    s=summarize(findings)
    lines=[f"Scanned {scanned} file(s): {s['critical']} critical, {s['high']} high, {s['medium']} medium, {s['low']} low"]
    for f in findings:
        lines.append(f"[{f.severity.upper()}] {f.rule} {f.category} {f.file}:{f.line}")
        lines.append(f"  evidence: {f.evidence}")
        lines.append(f"  why: {f.why} fix: {f.fix}")
    if not findings: lines.append("No findings. This is not a guarantee of safety.")
    return "\n".join(lines)

def render_json(findings, scanned):
    return json.dumps({"scanned_files":scanned,"summary":summarize(findings),
        "findings":[f.to_dict() for f in findings]},ensure_ascii=False,indent=2)
