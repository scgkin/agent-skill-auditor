"""Labeled sample evaluation. Malicious detected = >=1 high/critical finding.
Benign false positive = >=1 high/critical finding. Small hand-written set; not a real-world accuracy claim."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent.parent/"src"))
from agent_skill_auditor.scanner import scan_path

def evaluate():
    base=Path(__file__).parent.parent/"samples"
    result={}
    for label in ("malicious","benign"):
        files=sorted((base/label).iterdir()); flagged=[]
        for f in files:
            findings,_=scan_path(f)
            if any(x.severity in ("critical","high") for x in findings): flagged.append(f.name)
        result[label]=(len(flagged),len(files),flagged)
    return result

if __name__=="__main__":
    r=evaluate()
    print(f"malicious detected: {r['malicious'][0]}/{r['malicious'][1]}")
    print(f"benign false positives: {r['benign'][0]}/{r['benign'][1]} {r['benign'][2]}")
