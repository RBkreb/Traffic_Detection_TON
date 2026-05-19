#!/bin/bash
# Interleaved Traffic Orchestrator V4
# Normal browsing runs continuously in background between attack bursts
# NO set -e to prevent timeout from killing the whole script
set +e

SCRIPT_DIR="/tmp/attack_scripts"; LOG_DIR="/tmp/attack_logs"
source "${SCRIPT_DIR}/attack_config.sh" 2>/dev/null || true

TARGET="${TARGET:-172.30.0.20}"
PROXY="${http_proxy:-http://127.0.0.1:8080}"

# Attack burst durations (seconds)
D_BACKDOOR=30; D_DDOS=15; D_DOS=15; D_INJECTION=20; D_MITM=20
D_PASSWORD=30; D_RANSOMWARE=30; D_SCANNING=15; D_XSS=30
NORMAL_BURST=12      # seconds of normal browsing between attacks
NORMAL_PRE=15        # initial normal browsing before first attack

mkdir -p "$LOG_DIR"
ATTACK_LOG="$LOG_DIR/master_attack.log"

echo "=========================================" | tee "$ATTACK_LOG"
echo "INTERLEAVED ATTACK ORCHESTRATOR V5 (DNS+SSL)" | tee -a "$ATTACK_LOG"
echo "正常穿插: 攻击前${NORMAL_PRE}s + 间隔${NORMAL_BURST}s" | tee -a "$ATTACK_LOG"
echo "DNS/SSL 背景流量: 持续" | tee -a "$ATTACK_LOG"
echo "Proxy: $PROXY" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"

# Start DNS/SSL background traffic (runs entire duration)
DNS_DUR=$((NORMAL_PRE + 500))  # cover full attack window
bash /tmp/gen_dns_ssl_traffic.sh $DNS_DUR &
DNS_SSL_PID=$!
echo "[$(date '+%H:%M:%S')] DNS/SSL 背景流量启动 (PID $DNS_SSL_PID)" | tee -a "$ATTACK_LOG"

# Helper: run normal browsing for N seconds (background, non-blocking short version)
run_normal_burst() {
    local dur=$1
    local label=$2
    echo "[$(date '+%H:%M:%S')] 正常浏览 ${label}: ${dur}s" | tee -a "$ATTACK_LOG"
    timeout "$dur" python3 -c "
import urllib.request, re, time, random
T='http://172.30.0.20'
pages=['/','/login.php','/index.php','/instructions.php','/vulnerabilities/brute/','/vulnerabilities/exec/','/vulnerabilities/csrf/','/vulnerabilities/fi/','/vulnerabilities/captcha/','/about.php','/security.php','/vulnerabilities/sqli/','/vulnerabilities/xss_r/']
proxy=urllib.request.ProxyHandler({'http':'${PROXY}','https':'${PROXY}'})
opener=urllib.request.build_opener(proxy)
opener.open(f'{T}/login.php')
body=opener.open(f'{T}/login.php').read().decode(errors='ignore')
tok=re.search(r\"user_token.*?value='([^']+)'\",body)
tok=tok.group(1) if tok else ''
import urllib.parse
data=urllib.parse.urlencode({'username':'admin','password':'password','Login':'Login','user_token':tok}).encode()
opener.open(f'{T}/login.php',data=data)
start=time.time();cnt=0
while time.time()-start<${dur}:
    try:opener.open(f'{T}'+random.choice(pages));cnt+=1
    except:pass
    time.sleep(random.uniform(0.3,0.8))
print(f'浏览{cnt}页')
" 2>/dev/null
}

# Initial normal browsing
run_normal_burst "$NORMAL_PRE" "预热"

# Attack sequence with interleaved normal bursts
ATTACKS="backdoor ddos dos injection mitm password ransomware scanning xss"

for attack in $ATTACKS; do
    echo "" | tee -a "$ATTACK_LOG"
    echo ">>> [$(date '+%H:%M:%S')] ATTACK: $attack" | tee -a "$ATTACK_LOG"
    
    case "$attack" in
        backdoor)
            for i in $(seq 1 2); do
                bash "${SCRIPT_DIR}/01_backdoor.sh" &
                sleep 8
            done
            wait 2>/dev/null || true
            ;;
        ddos)
            bash "${SCRIPT_DIR}/02_ddos.sh" "$D_DDOS" &
            sleep 5
            # Mix normal traffic DURING ddos to create contrast
            run_normal_burst 8 "DDos期间" &
            wait 2>/dev/null || true
            ;;
        dos)
            timeout "$D_DOS" python3 "${SCRIPT_DIR}/03_dos.py" 2>/dev/null || true
            ;;
        injection)
            bash "${SCRIPT_DIR}/04_injection.sh"
            ;;
        mitm)
            bash "${SCRIPT_DIR}/05_mitm.sh" "$D_MITM" &
            run_normal_burst 10 "MitM期间" &
            wait 2>/dev/null || true
            ;;
        password)
            for i in $(seq 1 3); do
                python3 "${SCRIPT_DIR}/06_password.py" &
                sleep 5
            done
            wait 2>/dev/null || true
            ;;
        ransomware)
            timeout "$D_RANSOMWARE" python3 "${SCRIPT_DIR}/07_ransomware.py" 2>/dev/null || true
            ;;
        scanning)
            for i in $(seq 1 2); do
                bash "${SCRIPT_DIR}/08_scanning.sh" &
                sleep 5
            done
            wait 2>/dev/null || true
            ;;
        xss)
            for i in $(seq 1 3); do
                timeout 15 python3 "${SCRIPT_DIR}/09_xss.py" 2>/dev/null &
                sleep 5
            done
            wait 2>/dev/null || true
            ;;
    esac
    
    echo "<<< [$(date '+%H:%M:%S')] $attack 完成" | tee -a "$ATTACK_LOG"
    
    # Normal burst AFTER each attack (creates contrast)
    run_normal_burst "$NORMAL_BURST" "间隔"
done

echo "" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"
echo "ALL ATTACKS COMPLETE (Interleaved)" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"
