"""
mitmproxy addon: Payload Feature Extractor
Intercepts every HTTP flow and writes payload-level features to CSV.
Usage: mitmdump --mode regular --listen-port 8080 -s mitm_addon.py
"""
import csv
import os
import re
import math
import time
from collections import Counter

OUTPUT = os.environ.get("MITM_OUTPUT", "/tmp/payload_features.csv")

# SQL injection patterns in URL/body
SQLI_PATTERNS = [
    r"(?i)(\b(select|union|insert|update|delete|drop|alter)\b.*\b(from|into|set|table|database)\b)",
    r"(?i)(\bOR\b\s+\d+=\d+)",
    r"(?i)(\bAND\b\s+\d+=\d+)",
    r"(?i)(--\s*$|#\s*$|/\*.*\*/)",
    r"(?i)(\b(SLEEP|BENCHMARK)\s*\()",
    r"'(\s*OR\s+|\s*AND\s+)",
    r"(?i)(EXTRACTVALUE|UPDATEXML|CONCAT)\s*\(",
]

# XSS patterns
XSS_PATTERNS = [
    r"(?i)<script[^>]*>",
    r"(?i)onerror\s*=",
    r"(?i)onload\s*=",
    r"(?i)javascript\s*:",
    r"(?i)<img[^>]+onerror",
    r"(?i)<svg[^>]+onload",
    r"(?i)alert\s*\(",
    r"(?i)document\.cookie",
    r"(?i)<iframe[^>]*>",
    r"(?i)eval\s*\(",
]

# Command injection / webshell patterns
CMD_PATTERNS = [
    r"(?i)\bcmd\s*=",
    r"(?i)\bexec\s*=",
    r"(?i)\bsystem\s*\(",
    r"(?i)\bpassthru\s*\(",
    r"(?i)\bshell_exec\s*\(",
    r"(?i)/bin/(bash|sh|nc|netcat)\b",
    r"(?i)\bwget\s+http",
    r"(?i)\bcurl\s+http",
    r"(?i)php_uname\s*\(",
    r"(?i)C2_BEACON",
    r"(?i)webshell",
]

# Brute force patterns
BRUTE_PATTERNS = [
    r"(?i)username\s*=",
    r"(?i)password\s*=",
    r"(?i)Login\s*=\s*Login",
    r"(?i)wp-submit|wp-login",
]

class PayloadFeatureExtractor:
    def __init__(self):
        self.flows = []
        self.fieldnames = [
            "timestamp", "src_ip", "dst_ip", "method", "host", "path",
            "url_query", "req_body_len", "resp_status", "resp_body_len",
            "resp_content_type", "duration_ms",
            "has_sqli", "sqli_score", "has_xss", "xss_score",
            "has_cmd_inject", "cmd_score", "has_bruteforce",
            "url_param_count", "url_entropy", "body_entropy",
            "is_error", "is_redirect",
        ]
        self._write_header = not os.path.exists(OUTPUT)
        
    def _entropy(self, s):
        if not s: return 0.0
        cnt = Counter(s)
        length = len(s)
        return -sum((c/length) * math.log2(c/length) for c in cnt.values()) / max(1, math.log2(length))
    
    def _count_patterns(self, text, patterns):
        score = 0
        has_any = False
        for p in patterns:
            matches = re.findall(p, text)
            if matches:
                has_any = True
                score += len(matches)
        return has_any, min(score, 10)  # cap at 10
    
    def response(self, flow):
        """Called after full request-response cycle"""
        req = flow.request
        resp = flow.response
        
        t = time.time()
        src = flow.client_conn.address[0] if flow.client_conn else ""
        dst = flow.server_conn.address[0] if flow.server_conn else ""
        
        # URL features
        url = req.pretty_url
        path = req.path or "/"
        query = ""
        if "?" in path:
            path, query = path.split("?", 1)
        
        # Request body
        req_body = ""
        try:
            req_body = req.get_text() or ""
        except:
            pass
        
        # Response body
        resp_body = ""
        try:
            resp_body = resp.get_text() or ""
        except:
            pass
        
        # Combined text for pattern matching
        all_text = f"{url} {req_body} {resp_body}"
        
        # Pattern scores
        has_sqli, sqli_score = self._count_patterns(all_text, SQLI_PATTERNS)
        has_xss, xss_score = self._count_patterns(all_text, XSS_PATTERNS)
        has_cmd, cmd_score = self._count_patterns(all_text, CMD_PATTERNS)
        has_brute, _ = self._count_patterns(all_text, BRUTE_PATTERNS)
        
        # URL param count
        param_count = query.count("&") + 1 if query else 0
        
        row = {
            "timestamp": round(t, 1),
            "src_ip": src,
            "dst_ip": dst,
            "method": req.method,
            "host": req.host or "",
            "path": path[:200],
            "url_query": query[:200],
            "req_body_len": len(req_body),
            "resp_status": resp.status_code if resp else 0,
            "resp_body_len": len(resp_body),
            "resp_content_type": (resp.headers.get("content-type","")[:80] if resp else ""),
            "duration_ms": round((resp.timestamp_end - req.timestamp_start) * 1000, 1) if resp else 0,
            "has_sqli": int(has_sqli),
            "sqli_score": sqli_score,
            "has_xss": int(has_xss),
            "xss_score": xss_score,
            "has_cmd_inject": int(has_cmd),
            "cmd_score": cmd_score,
            "has_bruteforce": int(has_brute),
            "url_param_count": param_count,
            "url_entropy": round(self._entropy(query), 3),
            "body_entropy": round(self._entropy(req_body), 3),
            "is_error": int(resp.status_code >= 400 if resp else 0),
            "is_redirect": int(resp.status_code in (301,302,303,307) if resp else 0),
        }
        
        with open(OUTPUT, "a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=self.fieldnames)
            if self._write_header:
                writer.writeheader()
                self._write_header = False
            writer.writerow(row)
        
        self.flows.append(row)


addons = [PayloadFeatureExtractor()]
