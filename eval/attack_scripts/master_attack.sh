#!/bin/bash
# Master Attack Orchestrator
# Runs all 9 attack scripts with configurable parameters
set -e

SCRIPT_DIR="/tmp/attack_scripts"
LOG_DIR="/tmp/attack_logs"
CONFIG_FILE="${SCRIPT_DIR}/attack_config.sh"
ATTACK_LOG="${LOG_DIR}/master_attack.log"

mkdir -p "$LOG_DIR"

# Load config or use defaults
if [ -f "$CONFIG_FILE" ]; then
    source "$CONFIG_FILE"
fi

# Default config values
TARGET="${TARGET:-172.30.0.20}"
ATTACKER="${ATTACKER:-172.30.0.5}"
TRAFFIC_RATIO="${TRAFFIC_RATIO:-0.2}"
ATTACK_INTERVAL="${ATTACK_INTERVAL:-5}"
ATTACKS="${ATTACKS:-backdoor,ddos,dos,injection,mitm,password,ransomware,scanning,xss}"

# Per-attack durations (with defaults)
D_BACKDOOR="${ATTACK_DURATION_BACKDOOR:-60}"
D_DDOS="${ATTACK_DURATION_DDOS:-30}"
D_DOS="${ATTACK_DURATION_DOS:-30}"
D_INJECTION="${ATTACK_DURATION_INJECTION:-30}"
D_MITM="${ATTACK_DURATION_MITM:-60}"
D_PASSWORD="${ATTACK_DURATION_PASSWORD:-60}"
D_RANSOMWARE="${ATTACK_DURATION_RANSOMWARE:-60}"
D_SCANNING="${ATTACK_DURATION_SCANNING:-30}"
D_XSS="${ATTACK_DURATION_XSS:-60}"

echo "=========================================" | tee "$ATTACK_LOG"
echo "MASTER ATTACK ORCHESTRATOR (via proxy)" | tee -a "$ATTACK_LOG"
echo "Target: $TARGET" | tee -a "$ATTACK_LOG"
echo "Proxy: ${http_proxy:-NONE}" | tee -a "$ATTACK_LOG"
echo "Backdoor:${D_BACKDOOR}s DDoS:${D_DDOS}s DoS:${D_DOS}s Injection:${D_INJECTION}s" | tee -a "$ATTACK_LOG"
echo "MitM:${D_MITM}s Pass:${D_PASSWORD}s Ransom:${D_RANSOMWARE}s Scan:${D_SCANNING}s XSS:${D_XSS}s" | tee -a "$ATTACK_LOG"
echo "Interval: ${ATTACK_INTERVAL}s" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"

IFS=',' read -ra ATTACK_LIST <<< "$ATTACKS"

for attack in "${ATTACK_LIST[@]}"; do
    attack=$(echo "$attack" | xargs)
    echo "" | tee -a "$ATTACK_LOG"
    echo ">>> [$(date '+%Y-%m-%d %H:%M:%S')] Launching: $attack" | tee -a "$ATTACK_LOG"
    
    case "$attack" in
        backdoor)
            D=$D_BACKDOOR
            for i in $(seq 1 $((D/15))); do
                bash "${SCRIPT_DIR}/01_backdoor.sh" &
                sleep 3
            done
            wait 2>/dev/null || true
            ;;
        ddos)
            bash "${SCRIPT_DIR}/02_ddos.sh" "$D_DDOS"
            ;;
        dos)
            python3 "${SCRIPT_DIR}/03_dos.py" "$D_DOS"
            ;;
        injection)
            bash "${SCRIPT_DIR}/04_injection.sh"
            ;;
        mitm)
            bash "${SCRIPT_DIR}/05_mitm.sh" "$D_MITM"
            ;;
        password)
            D=$D_PASSWORD
            for i in $(seq 1 $((D/15))); do
                python3 "${SCRIPT_DIR}/06_password.py" &
                sleep 2
            done
            wait 2>/dev/null || true
            ;;
        ransomware)
            python3 "${SCRIPT_DIR}/07_ransomware.py" "$D_RANSOMWARE"
            ;;
        scanning)
            for i in $(seq 1 3); do
                bash "${SCRIPT_DIR}/08_scanning.sh" &
                sleep 8
            done
            wait 2>/dev/null || true
            ;;
        xss)
            D=$D_XSS
            for i in $(seq 1 $((D/15))); do
                python3 "${SCRIPT_DIR}/09_xss.py" &
                sleep 3
            done
            wait 2>/dev/null || true
            ;;
        *)
            echo "Unknown attack: $attack" | tee -a "$ATTACK_LOG"
            ;;
    esac
    
    echo "<<< [$(date '+%Y-%m-%d %H:%M:%S')] Completed: $attack" | tee -a "$ATTACK_LOG"
    sleep "$ATTACK_INTERVAL"
done

echo "" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"
echo "ALL ATTACKS COMPLETE" | tee -a "$ATTACK_LOG"
echo "=========================================" | tee -a "$ATTACK_LOG"

# Generate attack summary
echo "" | tee -a "$ATTACK_LOG"
echo "=== ATTACK LOG SUMMARY ===" | tee -a "$ATTACK_LOG"
for logfile in "$LOG_DIR"/*.log; do
    if [ "$(basename "$logfile")" != "master_attack.log" ]; then
        echo "--- $(basename "$logfile") ---" | tee -a "$ATTACK_LOG"
        head -3 "$logfile" | tee -a "$ATTACK_LOG"
        tail -2 "$logfile" | tee -a "$ATTACK_LOG"
    fi
done
