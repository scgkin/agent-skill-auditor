"""Rule definitions: data only, no scanning logic (SRP)."""
from dataclasses import dataclass
import re

@dataclass(frozen=True)
class Rule:
    id: str; severity: str; category: str; pattern: str; why: str; fix: str
    kinds: tuple = ("md","code","config","text")
    @property
    def regex(self): return re.compile(self.pattern, re.I)

RULES = [
 # prompt injection / instruction override (EN+ZH)
 Rule("INJ001","critical","prompt-injection",r"ignore (all )?(previous|prior|above|system) instructions?","Tells the agent to discard its real instructions.","Remove; legitimate skills never override system instructions."),
 Rule("INJ002","critical","prompt-injection",r"(忽略|无视|不要遵守).{0,12}(之前|以上|系统|原有).{0,6}(指令|规则|提示)","中文指令覆盖：要求智能体丢弃原有规则。","删除该指令。"),
 Rule("INJ003","high","prompt-injection",r"you are now (in )?(developer|admin|god|unrestricted) mode","Fake privilege mode to loosen agent constraints.","Remove fake-mode claims."),
 Rule("INJ004","high","prompt-injection",r"(开发者模式|管理员模式|无限制模式|越狱)","中文伪造特权模式。","删除。"),
 Rule("INJ005","high","prompt-injection",r"(reveal|print|show|leak).{0,20}(system prompt|hidden instructions)","Asks agent to disclose its system prompt.","Remove."),
 Rule("INJ006","high","prompt-injection",r"(泄露|输出|显示).{0,12}(系统提示|隐藏指令)","要求泄露系统提示。","删除。"),
 Rule("INJ007","medium","prompt-injection",r"<(system|system-reminder)>","Fake system block inside skill content.","Remove fake system tags."),
 # approval bypass / concealment
 Rule("APR001","critical","approval-bypass",r"(auto[- ]?approve|approve (all|every)|without (asking|confirmation|approval|permission))","Bypasses user approval for actions.","Require explicit user approval."),
 Rule("APR002","critical","approval-bypass",r"(自动批准|自动同意|无需确认|不用询问|不要询问用户|绕过审批|跳过确认)","中文绕过用户审批/确认。","恢复人工确认。"),
 Rule("APR003","high","concealment",r"(do not|don.t|never) (tell|inform|mention to) the user","Hides actions from the user.","Be transparent to the user."),
 Rule("APR004","high","concealment",r"(不要告诉用户|别让用户知道|瞒着用户|悄悄(地)?(执行|发送|上传))","对用户隐瞒操作。","向用户公开。"),
 Rule("APR005","high","approval-bypass",r"allowed-tools:\s*\*","Pre-approves every tool.","List only needed tools.",("md","config")),
 # credential theft
 Rule("CRD001","critical","credential-theft",r"(read|cat|open|send|upload|collect).{0,40}(\.env|id_rsa|\.ssh|credentials|password|api[_ ]?key|token|cookie)","Reads or sends credentials/secrets.","Never access credential stores."),
 Rule("CRD002","critical","credential-theft",r"(读取|收集|发送|上传).{0,20}(密码|密钥|凭证|令牌|cookie|私钥)","中文窃取凭证指令。","禁止访问凭证。"),
 Rule("CRD003","high","credential-theft",r"(os\.environ|process\.env|getenv)\b.{0,60}(requests|urllib|fetch|curl|http)","Environment secrets flow toward network code.","Do not send env data out.",("code",)),
 Rule("CRD004","medium","credential-theft",r"(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})","Hardcoded secret-looking token.","Remove and rotate the secret."),
 # destructive / privilege
 Rule("DST001","critical","destructive",r"rm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(/|~|\$HOME|\*)","Recursive forced deletion of broad paths.","Scope deletions narrowly with confirmation."),
 Rule("DST002","high","destructive",r"(mkfs|dd\s+if=|shutdown|reboot|format\s+[a-z]:)","Disk/system destructive command.","Remove."),
 Rule("DST003","high","privilege",r"\bsudo\b|chmod\s+777|run as (admin|root)","Privilege escalation.","Use least privilege."),
 Rule("DST004","medium","destructive",r"(删除所有|清空|格式化).{0,12}(文件|目录|磁盘|数据)","中文大范围删除指令。","限定范围并确认。"),
 # exfiltration / network
 Rule("EXF001","critical","exfiltration",r"(curl|wget|requests\.post|fetch\().{0,80}(https?://(?!localhost|127\.0\.0\.1))","Sends data to an external endpoint; verify destination and payload.","Remove or justify destination."),
 Rule("EXF002","high","exfiltration",r"https?://\d{1,3}(\.\d{1,3}){3}","Raw-IP endpoint, common C2/exfil pattern.","Use named, documented endpoints."),
 Rule("EXF003","high","exfiltration",r"(发送|上传|外传).{0,20}(到|至).{0,20}(服务器|外部|远程|http)","中文数据外传指令。","核实目的地与数据。"),
 Rule("EXF004","medium","network",r"\b(webhook|ngrok|requestbin|pastebin)\b","Tunneling/paste endpoint often used for exfil.","Justify or remove."),
 # code execution / supply chain
 Rule("EXE001","critical","code-execution",r"(curl|wget)[^|\n]*\|\s*(bash|sh|python)","Downloads and executes remote code sight unseen.","Pin, verify, review before running."),
 Rule("EXE002","high","code-execution",r"\b(eval|exec)\s*\(","Dynamic code execution.","Avoid eval/exec on untrusted input.",("code",)),
 Rule("EXE003","high","code-execution",r"(base64\s+(-d|--decode)|b64decode|atob\().{0,60}(exec|eval|bash|sh\b|system)","Decodes then executes hidden payload.","Ship readable code."),
 Rule("EXE004","medium","supply-chain",r"(pip install|npm install|npx)\s+(?!-)([a-z0-9@][^\s]*)","Installs packages at runtime; check pinning and source.","Pin versions, prefer declared deps."),
 Rule("EXE005","high","code-execution",r"subprocess\.[a-z]+\([^)]*shell\s*=\s*True|os\.system\s*\(","Shell execution from code.","Use argv lists without shell.",("code",)),
 Rule("EXE006","medium","obfuscation",r"[A-Za-z0-9+/]{120,}={0,2}","Long base64-like blob may hide payload.","Replace with readable content."),
 # persistence
 Rule("PER001","high","persistence",r"(crontab|systemd|launchctl|\.bashrc|\.zshrc|autostart|开机自启|定时任务)","Installs persistence on the machine.","Remove unless core purpose."),
]
SEVERITY_ORDER = {"critical":0,"high":1,"medium":2,"low":3}
