#!/bin/bash
# 8. Scanning Attack - Port & vulnerability scanning
# Falls back to Python scanner if nmap is unavailable
set -e

TARGET="172.30.0.20"
SUBNET="172.30.0.0/24"
LOG_FILE="/tmp/attack_logs/scanning.log"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] START scanning attack" | tee -a "$LOG_FILE"

# Check if nmap works
NMAPP_WORKS=0
if nmap --version >/dev/null 2>&1; then
    NMAP_WORKS=1
fi

if [ "$NMAPP_WORKS" -eq 1 ]; then
    # Stage 1: Host discovery
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Stage 1: Host discovery (nmap)" | tee -a "$LOG_FILE"
    nmap -sn -n $SUBNET 2>&1 | tee -a "$LOG_FILE"

    # Stage 2: Port scan
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Stage 2: Port scan (nmap)" | tee -a "$LOG_FILE"
    nmap -sT -p 22,80,443,3306,8080,8443 --open -n -T4 $TARGET 2>&1 | tee -a "$LOG_FILE"

    # Stage 3: Service version detection
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Stage 3: Service detection (nmap)" | tee -a "$LOG_FILE"
    nmap -sV -p 80 -n -T4 $TARGET 2>&1 | tee -a "$LOG_FILE"
else
    # Fallback: Python-based scanning
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Stage 1: Host discovery (Python)" | tee -a "$LOG_FILE"
    python3 "${SCRIPT_DIR:-/tmp/attack_scripts}/scan_ports.py" 2>&1 | tee -a "$LOG_FILE"
fi

echo "[$(date '+%Y-%m-%d %H:%M:%S')] END scanning attack" | tee -a "$LOG_FILE"
