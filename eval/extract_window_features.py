#!/usr/bin/env python3
"""Time-window feature extraction: pcap -> windowed features (1s intervals)"""
import subprocess, sys, csv, os
from collections import defaultdict

PCAP = sys.argv[1] if len(sys.argv) > 1 else "/tmp/captured_traffic.pcap"
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/toniot_window_features.csv"

FIELDS = [
    "frame.time_epoch","ip.proto","frame.len",
    "tcp.srcport","tcp.dstport","udp.srcport","udp.dstport",
    "dns.qry.class","dns.qry.type","dns.flags.rcode",
    "dns.flags.authoritative","dns.flags.recdesired","dns.flags.recavail","dns.flags.checkdisable",
    "ssl.handshake.version","ssl.handshake.ciphersuite","ssl.handshake.session_id","ssl.handshake.type",
    "http.request.method","http.request.version","http.response.code","http.content_type",
]

cmd = ["tshark","-r",PCAP,"-T","fields","-E","separator=|","-E","header=n","-E","quote=n"]
for f in FIELDS:
    cmd += ["-e",f]

print("Running tshark...", file=sys.stderr)
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

def safe(arr, idx, default=""):
    return arr[idx] if idx < len(arr) and arr[idx] else default

# Window state
WINDOW_SEC = 1.0
windows = defaultdict(lambda: {
    "pkts":0, "bytes":0, "tcp_pkts":0, "udp_pkts":0,
    "unique_src_ports":set(), "unique_dst_ports":set(),
    "dns_qclass":set(), "dns_qtype":set(), "dns_rcode":set(),
    "dns_AA":0, "dns_RD":0, "dns_RA":0, "dns_rejected":0,
    "ssl_version":set(), "ssl_cipher":set(), "ssl_resumed":0, "ssl_established":0,
    "http_method":set(), "http_version":set(),
    "http_status_codes":set(), "http_mime_types":set(),
    "http_req_count":0, "http_resp_count":0,
})

count = 0
first_t = None
for line in proc.stdout:
    count += 1
    if count % 500000 == 0:
        print(f"  {count} packets, {len(windows)} windows", file=sys.stderr)
    
    p = line.strip().split("|")
    if len(p) < 3:
        continue
    
    t = float(safe(p,0,"0"))
    if t <= 0:
        continue
    if first_t is None:
        first_t = t
    
    win = int((t - first_t) / WINDOW_SEC)
    w = windows[win]
    
    w["pkts"] += 1
    w["bytes"] += int(safe(p,2,"0"))
    
    proto = safe(p,1,"")
    if proto == "6": w["tcp_pkts"] += 1
    elif proto == "17": w["udp_pkts"] += 1
    
    sp = safe(p,3,safe(p,5,"0")); dp = safe(p,4,safe(p,6,"0"))
    if sp != "0": w["unique_src_ports"].add(sp)
    if dp != "0": w["unique_dst_ports"].add(dp)
    
    # DNS (7-13)
    if safe(p,7): w["dns_qclass"].add(safe(p,7))
    if safe(p,8): w["dns_qtype"].add(safe(p,8))
    if safe(p,9): w["dns_rcode"].add(safe(p,9))
    if safe(p,10): w["dns_AA"] += 1
    if safe(p,11): w["dns_RD"] += 1
    if safe(p,12): w["dns_RA"] += 1
    if safe(p,13): w["dns_rejected"] += 1
    
    # SSL (14-17)
    if safe(p,14): w["ssl_version"].add(safe(p,14))
    if safe(p,15): w["ssl_cipher"].add(safe(p,15))
    if safe(p,16): w["ssl_resumed"] += 1
    if safe(p,17): w["ssl_established"] += 1
    
    # HTTP (18-21)
    if safe(p,18): w["http_method"].add(safe(p,18)); w["http_req_count"] += 1
    if safe(p,19): w["http_version"].add(safe(p,19))
    if safe(p,20): w["http_status_codes"].add(safe(p,20)); w["http_resp_count"] += 1
    if safe(p,21): w["http_mime_types"].add(safe(p,21).split(";")[0])

proc.terminate()

print(f"Packets: {count}, Windows: {len(windows)}", file=sys.stderr)

# Output 20 features matching chi2 selection
# Map to numeric features: use counts/cardinalities as proxy for categoricals
COLS = [
    "window", "start_time",
    "src_port_unique", "dst_port_unique",           # proxy for src_port/dst_port
    "dns_qclass_unique", "dns_qtype_unique", "dns_rcode_unique",  # dns_qclass/qtype/rcode
    "dns_AA_count", "dns_RD_count", "dns_RA_count", "dns_rejected_count",  # dns flags
    "ssl_version_unique", "ssl_cipher_unique", "ssl_resumed_count", "ssl_established_count",
    "http_method_unique", "http_version_unique",
    "http_req_body_avg", "http_resp_body_avg",     # proxy for body len
    "http_status_unique", "http_mime_unique",       # proxy for status_code/mime
    "total_pkts", "total_bytes", "tcp_ratio",       # extra info
]

with open(OUTPUT, "w", newline="") as fh:
    wri = csv.writer(fh)
    wri.writerow(COLS)
    for win_idx in sorted(windows.keys()):
        w = windows[win_idx]
        row = [
            win_idx,
            round(first_t + win_idx * WINDOW_SEC, 1),
            len(w["unique_src_ports"]), len(w["unique_dst_ports"]),
            len(w["dns_qclass"]), len(w["dns_qtype"]), len(w["dns_rcode"]),
            w["dns_AA"], w["dns_RD"], w["dns_RA"], w["dns_rejected"],
            len(w["ssl_version"]), len(w["ssl_cipher"]), w["ssl_resumed"], w["ssl_established"],
            len(w["http_method"]), len(w["http_version"]),
            w["http_req_count"], w["http_resp_count"],
            len(w["http_status_codes"]), len(w["http_mime_types"]),
            w["pkts"], w["bytes"],
            round(w["tcp_pkts"] / max(1, w["pkts"]), 3),
        ]
        wri.writerow(row)

print(f"Saved: {OUTPUT} ({os.path.getsize(OUTPUT):,} bytes, {len(windows)} windows)", file=sys.stderr)
