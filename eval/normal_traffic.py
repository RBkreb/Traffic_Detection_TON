#!/usr/bin/env python3
# Normal Traffic Generator
# Simulates benign user browsing DVWA (no attacks, just normal page views)
import urllib.request
import urllib.parse
import re
import time
import random
from datetime import datetime

TARGET = "http://172.30.0.20"
LOG_FILE = "/tmp/attack_logs/normal_traffic.log"

# Pages a normal user might visit
BENIGN_PAGES = [
    "/", "/login.php", "/index.php", "/instructions.php",
    "/vulnerabilities/brute/", "/vulnerabilities/exec/",
    "/vulnerabilities/csrf/", "/vulnerabilities/fi/",
    "/vulnerabilities/upload/", "/vulnerabilities/captcha/",
    "/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/",
    "/vulnerabilities/xss_r/", "/vulnerabilities/xss_s/",
    "/about.php", "/security.php",
]

def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
    print(line, flush=True)

def get_session():
    cj = urllib.request.HTTPCookieProcessor()
    opener = urllib.request.build_opener(cj)

    resp = opener.open(f"{TARGET}/login.php")
    body = resp.read().decode(errors='ignore')
    token = re.search(r"user_token.*?value='([^']+)'", body)
    token = token.group(1) if token else ""

    data = urllib.parse.urlencode({
        "username": "admin", "password": "password",
        "Login": "Login", "user_token": token,
    }).encode()
    opener.open(f"{TARGET}/login.php", data=data)

    resp = opener.open(f"{TARGET}/index.php")
    body = resp.read().decode(errors='ignore')
    token = re.search(r"user_token.*?value='([^']+)'", body)
    token = token.group(1) if token else ""

    data = urllib.parse.urlencode({
        "security": "low", "seclev_submit": "Submit", "user_token": token,
    }).encode()
    opener.open(f"{TARGET}/security.php", data=data)
    return opener

def browse(opener, duration):
    """Browse pages like a normal user"""
    start = time.time()
    count = 0
    while time.time() - start < duration:
        page = random.choice(BENIGN_PAGES)
        try:
            resp = opener.open(f"{TARGET}{page}")
            body = resp.read()
            count += 1
            if count % 10 == 0:
                log(f"Browsed {count} pages (current: {page})")
        except Exception as e:
            pass
        time.sleep(random.uniform(0.3, 1.5))
    log(f"Browsing complete: {count} pages in {duration}s")

if __name__ == "__main__":
    import sys
    duration = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    log(f"START normal traffic generation: {duration}s")
    opener = get_session()
    browse(opener, duration)
    log(f"END normal traffic generation")
