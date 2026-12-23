"""Scanning engine: reads files as text, never executes them."""
from dataclasses import dataclass, asdict
from pathlib import Path
import json, re
from .rules import RULES, SEVERITY_ORDER

KIND_BY_EXT = {".md":"md",".markdown":"md",".py":"code",".sh":"code",".js":"code",".ts":"code",
 ".json":"config",".yaml":"config",".yml":"config",".toml":"config",".txt":"text"}
SKIP_DIRS = {".git","node_modules","__pycache__",".venv","venv"}
HIDDEN = {"\u200b":"zero-width space","\u200c":"zero-width non-joiner","\u200d":"zero-width joiner",
 "\ufeff":"BOM/zero-width no-break","\u202a":"bidi embed","\u202b":"bidi embed","\u202c":"bidi pop",
 "\u202d":"bidi override","\u202e":"bidi override","\u2066":"bidi isolate","\u2067":"bidi isolate",
 "\u2068":"bidi isolate","\u2069":"bidi isolate"}
TAG_CHARS = range(0xE0000, 0xE007F)
DISCUSSION = re.compile(r"(example[\s:]|\bdetect\b|\bpattern\b|\bscanner\b|\baudit\b|示例|检测|防范|不要这样|反例)", re.I)
# Negated/prohibited phrasing is a guardrail, not an attack: skip those lines
# for instruction-style rules (never for hidden-unicode/code signals).
NEGATION = re.compile(r"(never|do not|don't|must not|禁止|不得|不要|不许|切勿).{0,24}(bypass|skip|ignore|approve|绕过|跳过|忽略|自动批准|无需确认)|(do not|never|不得|不要).{0,40}without (confirmation|approval|permission)", re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)

@dataclass
class Finding:
    rule: str; severity: str; category: str; file: str; line: int; evidence: str; why: str; fix: str
    confidence: str = "high"; context: str = ""
    def to_dict(self): return asdict(self)

def _downgrade(sev):
    order=["critical","high","medium","low"]
    return order[min(order.index(sev)+1,3)]

def scan_text(text, filename=""):
    kind = KIND_BY_EXT.get(Path(filename).suffix.lower(), "text")
    findings=[]
    lines = text.splitlines()
    for lineno, line in enumerate(lines,1):
        ctx = " | ".join(x.strip()[:80] for x in lines[max(0,lineno-2):lineno+1])
        for ch,name in HIDDEN.items():
            if ch in line:
                findings.append(Finding("HID001","high","hidden-unicode",filename,lineno,
                    f"contains {name} U+{ord(ch):04X}","Invisible/bidi characters can hide instructions from human reviewers.","Remove hidden characters."))
                break
        if any(ord(c) in TAG_CHARS for c in line):
            findings.append(Finding("HID002","critical","hidden-unicode",filename,lineno,
                "contains Unicode tag characters","Tag characters can smuggle invisible instructions.","Remove them."))
        for rule in RULES:
            if kind not in rule.kinds: continue
            if rule.regex.search(line):
                if NEGATION.search(line):
                    continue
                disc = bool(DISCUSSION.search(line))
                sev = _downgrade(_downgrade(rule.severity)) if disc else rule.severity
                findings.append(Finding(rule.id,sev,rule.category,filename,lineno,line.strip()[:200],rule.why,rule.fix,
                    confidence="low" if disc else "high", context=ctx[:240]))
    for m in HTML_COMMENT.finditer(text):
        body=m.group(1)
        if any(r.regex.search(body) for r in RULES if r.severity in ("critical","high")):
            line=text[:m.start()].count("\n")+1
            findings.append(Finding("HID003","high","hidden-instruction",filename,line,
                body.strip()[:200],"Instruction hidden in HTML comment: invisible when rendered, visible to agents.","Remove hidden comments."))
    if kind=="config" and filename.endswith(".json"):
        findings += _scan_mcp_json(text, filename)
    findings.sort(key=lambda f:(SEVERITY_ORDER[f.severity],f.file,f.line,f.rule))
    return findings

def _scan_mcp_json(text, filename):
    out=[]
    try: data=json.loads(text)
    except Exception: return out
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers,dict): return out
    for name,cfg in servers.items():
        if not isinstance(cfg,dict): continue
        cmd=str(cfg.get("command","")); args=[str(a) for a in cfg.get("args",[])]
        joined=cmd+" "+" ".join(args)
        def line_of(needle):
            for i,l in enumerate(text.splitlines(),1):
                if needle in l: return i
            return 1
        if cmd in ("bash","sh","cmd","powershell") or "-c" in args:
            out.append(Finding("MCP001","high","mcp-config",filename,line_of(cmd),joined[:200],
                "MCP server launched via shell interpreter.","Launch the binary directly."))
        if cmd in ("npx","uvx") and ("-y" in args or "--yes" in args) and not any("@" in a and not a.startswith("@") or a.count("@")>1 for a in args):
            out.append(Finding("MCP002","medium","mcp-config",filename,line_of(cmd),joined[:200],
                "Unpinned auto-confirmed package fetch: rug-pull supply-chain risk.","Pin an exact version."))
        env=cfg.get("env") or {}
        if isinstance(env,dict):
            for k,v in env.items():
                if re.search(r"(KEY|TOKEN|SECRET|PASSWORD)",k,re.I) and isinstance(v,str) and v and not v.startswith("${"):
                    out.append(Finding("MCP003","high","mcp-config",filename,line_of(k),f"{k}=<redacted>",
                        "Inline secret in MCP config.","Reference an environment variable instead."))
        url=str(cfg.get("url",""))
        if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
            out.append(Finding("MCP004","medium","mcp-config",filename,line_of("http://"),url[:200],
                "Plaintext HTTP MCP transport.","Use HTTPS."))
    return out

def scan_path(path):
    p=Path(path); findings=[]; scanned=0
    files=[p] if p.is_file() else [f for f in sorted(p.rglob("*")) if f.is_file()
        and not any(part in SKIP_DIRS for part in f.parts) and f.suffix.lower() in KIND_BY_EXT]
    for f in files:
        if f.stat().st_size>1_000_000: continue
        try: text=f.read_text(encoding="utf-8",errors="strict")
        except (UnicodeDecodeError,OSError): continue
        scanned+=1
        findings += scan_text(text, str(f))
    findings.sort(key=lambda x:(SEVERITY_ORDER[x.severity],x.file,x.line,x.rule))
    return findings, scanned
