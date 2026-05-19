#!/usr/bin/env python3
"""
Sliding Window Feature Extractor
Extracts per-second time-window features from pcap:
  packet rate, byte rate, SYN count, unique IPs, protocol ratios, etc.
Also merges with mitmproxy payload features per window.
Output: CSV of time windows with 15+ features for classification.
"""
import subprocess, sys, csv, os, json
from collections import defaultdict, Counter

PCAP = sys.argv[1] if len(sys.argv) > 1 else "/tmp/captured_traffic.pcap"
PAYLOAD_CSV = sys.argv[2] if len(sys.argv) > 2 else "/tmp/payload_features.csv"
OUTPUT = sys.argv[3] if len(sys.argv) > 3 else "/tmp/window_features.csv"
WINDOW_SEC = 1.0

# ====== Step 1: Per-second packet stats from tshark ======
print("Step 1: Extracting per-second stats...", file=sys.stderr)

# tshark -z io,stat,1 gives per-second packet/byte counts
cmd = ["tshark", "-r", PCAP, "-q", "-z", f"io,stat,{WINDOW_SEC}",
       "tcp.flags.syn==1", "ip.proto==6", "ip.proto==17",
       "tcp.flags.syn==1&&tcp.flags.ack==1"]

proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
# Parse output (format: | Interval | Frames | bytes | rate1 | rate2 | ...)

# Also get per-second flows/connections
cmd2 = ["tshark", "-r", PCAP, "-T", "fields", "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst", "-e", "tcp.dstport",
        "-e", "ip.proto", "-e", "frame.len", "-e", "tcp.flags.syn",
        "-e", "tcp.flags.ack", "-e", "tcp.flags.reset",
        "-E", "separator=|", "-E", "header=n", "-E", "quote=n"]

print("Step 2: Per-packet window aggregation...", file=sys.stderr)
proc2 = subprocess.Popen(cmd2, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

# Window state
windows = defaultdict(lambda: {
    "pkts":0, "bytes":0, "tcp_pkts":0, "udp_pkts":0,
    "syn_count":0, "synack_count":0, "rst_count":0,
    "unique_src":set(), "unique_dst":set(),
    "unique_src_ports":set(), "unique_dst_ports":set(),
    "t_first":1e18, "t_last":0,
})

first_t = None
count = 0
for line in proc2.stdout:
    count += 1
    if count % 500000 == 0:
        print(f"  {count} pkts, {len(windows)} windows", file=sys.stderr)
    p = line.strip().split("|")
    if len(p) < 8: continue
    
    t = float(p[0])
    if t <= 0: continue
    if first_t is None: first_t = t
    
    win = int((t - first_t) / WINDOW_SEC)
    w = windows[win]
    
    w["pkts"] += 1
    f_len = int(p[6] or 0)
    w["bytes"] += f_len
    w["t_first"] = min(w["t_first"], t)
    w["t_last"] = max(w["t_last"], t)
    
    sip = p[1] or ""; dip = p[3] or ""
    if sip: w["unique_src"].add(sip)
    if dip: w["unique_dst"].add(dip)
    if p[2]: w["unique_src_ports"].add(p[2])
    if p[4]: w["unique_dst_ports"].add(p[4])
    
    proto = p[5]
    if proto == "6": w["tcp_pkts"] += 1
    elif proto == "17": w["udp_pkts"] += 1
    
    if p[7] == "1": w["syn_count"] += 1
    if p[7] == "1" and p[8] == "1": w["synack_count"] += 1
    if p[9] == "1": w["rst_count"] += 1

proc2.terminate()
print(f"Packets: {count}, Windows: {len(windows)}", file=sys.stderr)

# ====== Step 2: Merge mitmproxy payload features per window ======
print("Step 3: Merging payload features...", file=sys.stderr)
payload_windows = defaultdict(lambda: {"http_req":0, "http_err":0, "has_sqli":0, 
                                         "has_xss":0, "has_cmd":0, "has_brute":0,
                                         "req_body_sum":0, "resp_body_sum":0})

if os.path.exists(PAYLOAD_CSV):
    with open(PAYLOAD_CSV) as f:
        reader = csv.DictReader(f)
        for row in reader:
            t = float(row.get("timestamp", 0))
            if t <= 0 or first_t is None: continue
            win = int((t - first_t) / WINDOW_SEC)
            pw = payload_windows[win]
            pw["http_req"] += 1
            if int(row.get("is_error", 0)): pw["http_err"] += 1
            pw["has_sqli"] += int(row.get("has_sqli", 0))
            pw["has_xss"] += int(row.get("has_xss", 0))
            pw["has_cmd"] += int(row.get("has_cmd_inject", 0))
            pw["has_brute"] += int(row.get("has_bruteforce", 0))
            pw["req_body_sum"] += int(row.get("req_body_len", 0))
            pw["resp_body_sum"] += int(row.get("resp_body_len", 0))

# ====== Step 3: Output combined features ======
print("Step 4: Writing output...", file=sys.stderr)

FEATURES = [
    "window_id", "start_time",
    "pkt_count", "byte_count", "avg_pkt_size",
    "tcp_pkt_count", "udp_pkt_count", "tcp_ratio",
    "syn_count", "synack_count", "rst_count",
    "unique_src_ips", "unique_dst_ips",
    "unique_src_ports", "unique_dst_ports",
    "http_requests", "http_errors",
    "sqli_score", "xss_score", "cmd_score", "brute_score",
    "req_body_sum", "resp_body_sum",
    "is_high_traffic",     # >50000 pkts = DDoS
    "is_medium_traffic",   # 5000-50000 pkts = DoS scan
    "has_arp_clue",        # many unique src MAC-like pattern
]

with open(OUTPUT, "w", newline="") as f:
    wri = csv.DictWriter(f, fieldnames=FEATURES)
    wri.writeheader()
    
    for win_id in sorted(set(list(windows.keys()) + list(payload_windows.keys()))):
        w = windows.get(win_id, {})
        pw = payload_windows.get(win_id, {})
        
        pkt_count = w.get("pkts", 0)
        row = {
            "window_id": win_id,
            "start_time": round(first_t + win_id * WINDOW_SEC, 1) if first_t else 0,
            "pkt_count": pkt_count,
            "byte_count": w.get("bytes", 0),
            "avg_pkt_size": round(w.get("bytes", 0) / max(1, pkt_count), 1),
            "tcp_pkt_count": w.get("tcp_pkts", 0),
            "udp_pkt_count": w.get("udp_pkts", 0),
            "tcp_ratio": round(w.get("tcp_pkts", 0) / max(1, pkt_count), 3),
            "syn_count": w.get("syn_count", 0),
            "synack_count": w.get("synack_count", 0),
            "rst_count": w.get("rst_count", 0),
            "unique_src_ips": len(w.get("unique_src", set())),
            "unique_dst_ips": len(w.get("unique_dst", set())),
            "unique_src_ports": len(w.get("unique_src_ports", set())),
            "unique_dst_ports": len(w.get("unique_dst_ports", set())),
            "http_requests": pw.get("http_req", 0),
            "http_errors": pw.get("http_err", 0),
            "sqli_score": pw.get("has_sqli", 0),
            "xss_score": pw.get("has_xss", 0),
            "cmd_score": pw.get("has_cmd", 0),
            "brute_score": pw.get("has_brute", 0),
            "req_body_sum": pw.get("req_body_sum", 0),
            "resp_body_sum": pw.get("resp_body_sum", 0),
            "is_high_traffic": 1 if pkt_count > 50000 else 0,
            "is_medium_traffic": 1 if 5000 < pkt_count <= 50000 else 0,
            "has_arp_clue": 1 if (w.get("syn_count", 0) == 0 and pkt_count > 10 and w.get("tcp_pkts", 0) == 0) else 0,
        }
        wri.writerow(row)

print(f"Saved: {OUTPUT} ({os.path.getsize(OUTPUT):,} bytes, {len(windows)} windows)", file=sys.stderr)
