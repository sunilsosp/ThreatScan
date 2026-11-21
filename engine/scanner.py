"""ThreatScan engine: offline heuristic scanner (Python standard library only).
Run: python engine/scanner.py   -> listens on http://127.0.0.1:5001
POST /scan {"kind": "file|url|text", "content": "<base64 for file, plain otherwise>"}
"""
import base64, json, math, re
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

FILE_RULES = [  # (name, regex on bytes, points)
    ("EICAR antivirus test string", rb"EICAR-STANDARD-ANTIVIRUS-TEST-FILE", 100),
    ("PowerShell encoded command", rb"(?i)powershell[^\n]{0,40}-e(nc|ncodedcommand)\b", 45),
    ("PowerShell download cradle", rb"(?i)(Invoke-Expression|IEX\s*\(|DownloadString|Net\.WebClient)", 40),
    ("Windows script shell", rb"(?i)(WScript\.Shell|Scripting\.FileSystemObject)", 30),
    ("Reverse shell pattern", rb"(?i)(/bin/(ba)?sh -i|nc(at)? [^\n]{0,30}-e |bash -c .{0,20}/dev/tcp/)", 55),
    ("Credential dumping tool", rb"(?i)(mimikatz|sekurlsa|lsass\.exe)", 50),
    ("Base64 decode + eval", rb"(?i)(eval\s*\(\s*(base64_decode|atob)|exec\s*\(\s*base64)", 45),
    ("Shell command execution", rb"(?i)(os\.system|subprocess\.(Popen|call)|Runtime\.getRuntime\(\)\.exec|cmd\.exe /c)", 15),
    ("Persistence via registry Run key", rb"(?i)CurrentVersion\\Run", 30),
    ("Ransom note wording", rb"(?i)(your files (have been|are) encrypted|decrypt your files|bitcoin wallet)", 45),
]
TLDS = {"zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "support"}
SHORT = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
WORDS = ("login", "verify", "secure", "update", "account", "bank", "wallet", "password", "confirm", "invoice")
SMS = [("Urgency or threat", r"(?i)(urgent|immediately|within 24 hours|suspended|blocked|last warning)", 20),
       ("Asks for OTP, PIN or password", r"(?i)(otp|pin|password|cvv|card number)", 30),
       ("Prize or refund lure", r"(?i)(you (have )?won|lottery|refund|reward|free gift|claim now)", 25),
       ("Impersonates bank or authority", r"(?i)(bank|kyc|income tax|customs|courier|delivery failed)", 20)]

def entropy(b):
    if not b: return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())

def scan_file(data):
    f = [{"rule": n, "points": p} for n, rx, p in FILE_RULES if re.search(rx, data)]
    e = entropy(data[:200000])
    if len(data) > 2000 and e > 7.5:
        f.append({"rule": f"Very high entropy ({e:.2f}), possibly packed or encrypted", "points": 20})
    if data[:2] == b"MZ" and not f:
        f.append({"rule": "Windows executable (no known bad pattern found)", "points": 10})
    return f

def scan_url(url):
    f = []
    u = urlparse(url if "://" in url else "http://" + url)
    host = (u.hostname or "").lower()
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host): f.append({"rule": "Host is a raw IP address", "points": 35})
    if "@" in u.netloc: f.append({"rule": "Contains '@' to hide the real host", "points": 35})
    if host.startswith("xn--") or ".xn--" in host: f.append({"rule": "Punycode domain (lookalike risk)", "points": 30})
    if host in SHORT: f.append({"rule": "URL shortener hides the destination", "points": 20})
    if host.rsplit(".", 1)[-1] in TLDS: f.append({"rule": "Suspicious top-level domain", "points": 20})
    if host.count(".") >= 4: f.append({"rule": "Too many subdomains", "points": 20})
    if u.scheme == "http": f.append({"rule": "Not using HTTPS", "points": 10})
    if len(url) > 100: f.append({"rule": "Unusually long URL", "points": 10})
    hits = [w for w in WORDS if w in url.lower()]
    if hits: f.append({"rule": "Credential-style keywords: " + ", ".join(hits[:4]), "points": 8 * min(len(hits), 3)})
    if host.count("-") >= 3: f.append({"rule": "Many hyphens in domain", "points": 10})
    return f

def scan_text(text):
    f = [{"rule": n, "points": p} for n, rx, p in SMS if re.search(rx, text)]
    if re.search(r"https?://|www\.", text): f.append({"rule": "Contains a link", "points": 10})
    for x in re.findall(r"https?://\S+", text)[:3]:
        f += [dict(i, rule=i["rule"] + " (link)") for i in scan_url(x) if i["points"] >= 20]
    return f

def run(kind, content):
    if kind == "file": findings = scan_file(base64.b64decode(content))
    elif kind == "url": findings = scan_url(content.strip())
    else: findings = scan_text(content)
    score = min(100, sum(i["points"] for i in findings))
    return {"score": score, "verdict": "malicious" if score >= 70 else "suspicious" if score >= 35 else "clean", "findings": findings}

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            out, code = run(body.get("kind", "text"), body.get("content", "")), 200
        except Exception as ex:
            out, code = {"error": str(ex)}, 400
        raw = json.dumps(out).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def log_message(self, *a): pass

if __name__ == "__main__":
    print("ThreatScan engine on http://127.0.0.1:5001")
    HTTPServer(("127.0.0.1", 5001), H).serve_forever()
