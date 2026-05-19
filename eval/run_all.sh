#!/bin/bash
# Master Evaluation Runner V3 — with mitmproxy payload features
set -e

KALI="angry_banach"
OUTPUT_DIR="/windows/d/hermesPR/Traffic_Detect/eval/output"
NORMAL_DURATION=${1:-120}
PROXY_PORT=8080

echo "==============================================="
echo "  TON_IoT 评估 V3 (协议+载荷特征)"
echo "==============================================="
echo "正常流量: ${NORMAL_DURATION}s | 代理端口: $PROXY_PORT"
echo "==============================================="

mkdir -p "$OUTPUT_DIR"

# Step 1: Ensure containers running
docker start "$KALI" netshoot-sniffer dvwa-target 2>/dev/null || true
sleep 2

# Step 2: Deploy scripts
echo "[1/6] 部署脚本..."
docker cp /windows/d/hermesPR/Traffic_Detect/eval/attack_scripts/. "$KALI":/tmp/attack_scripts/
docker cp /windows/d/hermesPR/Traffic_Detect/eval/normal_traffic.py "$KALI":/tmp/
docker cp /windows/d/hermesPR/Traffic_Detect/eval/mitm_addon.py "$KALI":/tmp/
docker exec "$KALI" bash -c '
    chmod +x /tmp/attack_scripts/*.{sh,py} /tmp/normal_traffic.py
    mkdir -p /tmp/attack_logs
    rm -f /tmp/attack_logs/*.log /tmp/attack_capture.pcap /tmp/payload_features.csv
'

# Step 3: Start mitmproxy with addon
echo "[2/6] 启动 mitmproxy 载荷特征提取..."
docker exec -d "$KALI" bash -c "
    MITM_OUTPUT=/tmp/payload_features.csv mitmdump -q --mode regular --listen-port $PROXY_PORT -s /tmp/mitm_addon.py > /tmp/mitmdump.log 2>&1
"
sleep 2
echo "  mitmdump 运行中 (端口 $PROXY_PORT)"

# Step 4: Start tcpdump capture + normal traffic
echo "[3/6] 启动 tcpdump 抓包..."
docker exec -d "$KALI" tcpdump -i eth0 -w /tmp/attack_capture.pcap tcp or udp or icmp or arp 2>/dev/null

echo "[4/6] 启动正常流量 (${NORMAL_DURATION}s, 通过代理)..."
docker exec -d "$KALI" bash -c "
    export http_proxy=http://127.0.0.1:$PROXY_PORT
    export https_proxy=http://127.0.0.1:$PROXY_PORT
    python3 /tmp/normal_traffic.py $NORMAL_DURATION
"

# Step 5: Delay then run attacks through proxy
echo "[5/6] 延迟 15s 后启动攻击序列..."
sleep 15

docker exec "$KALI" bash -c "
    export http_proxy=http://127.0.0.1:$PROXY_PORT
    export https_proxy=http://127.0.0.1:$PROXY_PORT
    export SCRIPT_DIR=/tmp/attack_scripts
    bash /tmp/attack_scripts/master_interleaved.sh
" 2>&1 | tee "$OUTPUT_DIR/attack_run.log"

# Step 6: Wait then stop
echo "[6/6] 等待完成并停止..."
sleep 5

docker exec "$KALI" pkill tcpdump 2>/dev/null || true
docker exec "$KALI" pkill -f mitmdump 2>/dev/null || true
sleep 2

# Extract artifacts
docker cp "$KALI":/tmp/attack_capture.pcap "$OUTPUT_DIR/captured_traffic.pcap" 2>/dev/null
docker cp "$KALI":/tmp/payload_features.csv "$OUTPUT_DIR/payload_features.csv" 2>/dev/null
docker cp "$KALI":/tmp/attack_logs/. "$OUTPUT_DIR/attack_logs/" 2>/dev/null

PCAP_SIZE=$(ls -lh "$OUTPUT_DIR/captured_traffic.pcap" 2>/dev/null | awk '{print $5}')
PAYLOAD_SIZE=$(ls -lh "$OUTPUT_DIR/payload_features.csv" 2>/dev/null | awk '{print $5}')
PAYLOAD_LINES=$(wc -l < "$OUTPUT_DIR/payload_features.csv" 2>/dev/null || echo 0)

echo ""
echo "==============================================="
echo "  完成"
echo "==============================================="
echo "PCAP:         $OUTPUT_DIR/captured_traffic.pcap ($PCAP_SIZE)"
echo "载荷特征:     $OUTPUT_DIR/payload_features.csv ($PAYLOAD_SIZE, $PAYLOAD_LINES 行)"
echo "攻击日志:     $OUTPUT_DIR/attack_logs/"
echo ""
echo "下一步: extract_windows_v2.py + classify_windows.py 进行评估"
echo ""
echo "=== 运行窗口特征提取 ==="
docker cp netshoot-sniffer:/tmp/payload_features.csv /tmp/payload_features.csv 2>/dev/null || true
docker exec netshoot-sniffer sh -c "python3 /tmp/extract_windows_v2.py /tmp/cap1.pcap /tmp/payload_features.csv /tmp/window_features.csv" 2>&1
docker cp netshoot-sniffer:/tmp/window_features.csv "$OUTPUT_DIR/window_features.csv" 2>/dev/null
echo ""
echo "=== 运行窗口分类 ==="
# Run host-side
python3 "$(dirname "$0")/classify_windows.py" "$OUTPUT_DIR/window_features.csv" "$OUTPUT_DIR/attack_logs/" "$OUTPUT_DIR/" 2>&1
