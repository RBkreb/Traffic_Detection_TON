#!/bin/bash
# Host-side orchestrator for Netshoot packet capture
# Copy this script and run on host (not inside container)

PCAP_FILE="/tmp/attack_capture.pcap"
LOG_DIR="/tmp/capture_logs"

mkdir -p "$LOG_DIR"

echo "[$(date '+%Y-%m-%d %H:%M:%S')] Starting packet capture on netshoot-sniffer..."
docker exec -d netshoot-sniffer sh -c "
    mkdir -p $LOG_DIR
    tcpdump -i eth0 -w $PCAP_FILE -v tcp or udp or icmp or arp 2>$LOG_DIR/tcpdump_stderr.log
"
CAPTURE_STARTED=$?

echo "Capture PID started (exit=$CAPTURE_STARTED)"
echo "PCAP file: $PCAP_FILE (inside netshoot-sniffer container)"
echo ""
echo "To check capture progress:"
echo "  docker exec netshoot-sniffer ls -lh $PCAP_FILE"
echo "  docker exec netshoot-sniffer tcpdump -r $PCAP_FILE -nn | wc -l"
echo ""
echo "To stop capture and extract:"
echo "  docker exec netshoot-sniffer pkill tcpdump"
echo "  docker cp netshoot-sniffer:$PCAP_FILE /tmp/captured_traffic.pcap"
