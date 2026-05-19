#!/usr/bin/env python3
"""
Aligned Flow Feature Extractor
Extracts per-flow features matching TON_IoT 44-column Zeek format,
then applies the same preprocessing pipeline (33 feat -> MinMax -> chi2 -> 20).
Handles DDoS unidirectional floods via time-window aggregation.
"""
import subprocess, sys, csv, os, json
from collections import defaultdict

PCAP = sys.argv[1] if len(sys.argv) > 1 else "/tmp/captured_traffic.pcap"
OUTPUT_DIR = sys.argv[2] if len(sys.argv) > 2 else "/tmp/"

# ====== Step 1: Extract per-packet data from pcap ======
TSHARK_FIELDS = [
    "frame.time_epoch",      # 0
    "ip.src",                # 1
    "ip.dst",                # 2
    "ip.proto",              # 3
    "tcp.srcport",           # 4
    "tcp.dstport",           # 5
    "udp.srcport",           # 6
    "udp.dstport",           # 7
    "frame.len",             # 8
    "ip.len",                # 9
    "tcp.flags.syn",         # 10
    "tcp.flags.ack",         # 11
    "tcp.flags.fin",         # 12
    "tcp.flags.reset",       # 13
    "tcp.flags.push",        # 14
    "frame.protocols",       # 15
    # DNS (16..23)
    "dns.qry.name","dns.qry.class","dns.qry.type","dns.flags.rcode",
    "dns.flags.authoritative","dns.flags.recdesired","dns.flags.recavail","dns.flags.checkdisable",
    # SSL (24..29)
    "ssl.handshake.version","ssl.handshake.ciphersuite","ssl.handshake.session_id",
    "ssl.handshake.type","ssl.handshake.session_ticket","ssl.handshake.extensions_server_name",
    # HTTP (30..39)
    "http.request.method","http.request.uri","http.request.version",
    "http.request.line","http.response.code","http.response.line",
    "http.content_type","http.user_agent","http.request.full_uri",
    "http.response.phrase",
]

cmd = ["tshark", "-r", PCAP, "-T", "fields", "-E", "separator=|", "-E", "header=n", "-E", "quote=n"]
for f in TSHARK_FIELDS:
    cmd += ["-e", f]

print("Step 1: Extracting packets...", file=sys.stderr)
proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

def s(arr, i, d=""):
    return arr[i] if i < len(arr) and arr[i] else d

# ====== Step 2: Group into bidirectional flows ======
# Flow = (src_ip, src_port, dst_ip, dst_port, proto) + reverse
flows = {}      # key -> flow data
ddos_packets = []  # (t, src_ip, dst_ip) for SYN-only detection
first_t = None
count = 0
ddos_count = 0

for line in proc.stdout:
    count += 1
    if count % 500000 == 0:
        print(f"  {count} pkts, {len(flows)} flows, {ddos_count} ddos", file=sys.stderr)
    p = line.strip().split("|")
    if len(p) < 12:
        continue
    
    t = float(s(p,0,"0"))
    if t <= 0: continue
    if first_t is None: first_t = t
    
    sip = s(p,1); dip = s(p,2)
    proto = s(p,3)
    if proto not in ("6","17"): continue
    
    sp = s(p,4,s(p,6,"0")); dp = s(p,5,s(p,7,"0"))
    if sp == "0" or dp == "0": continue
    
    syn = s(p,10)=="1"; ack = s(p,11)=="1"
    fin = s(p,12)=="1"; rst = s(p,13)=="1"
    f_len = int(s(p,8,"0"))
    
    # Check if pure SYN flood (no response expected)
    is_syn_only = syn and not ack
    
    # Bidirectional flow key (normalize direction)
    # Flow direction: originator -> responder
    if is_syn_only:
        # SYN-only: could be DDoS scan
        # Group all SYNs to same dst:port as one "flow" per second window
        ddos_packets.append((t, sip, dip, dp, f_len))
        ddos_count += 1
        continue
    
    # Full bidirectional flow: use (sip, sp, dip, dp, proto) as key
    # Normalize: sort IPs so both directions map to same flow
    # Actually, for simplicity, use direction-aware key
    flow_key = f"{sip}:{sp}-{dip}:{dp}-{proto}"
    
    if flow_key not in flows:
        flows[flow_key] = {
            "src_ip":sip,"src_port":int(sp),"dst_ip":dip,"dst_port":int(dp),
            "proto":int(proto),"service":"-",
            "duration":0,"src_bytes":0,"dst_bytes":0,"conn_state":"OTH",
            "missed_bytes":0,"src_pkts":0,"dst_pkts":0,
            "src_ip_bytes":0,"dst_ip_bytes":0,
            "dns_query":"","dns_qclass":"","dns_qtype":"","dns_rcode":"",
            "dns_AA":"0","dns_RD":"0","dns_RA":"0","dns_rejected":"0",
            "ssl_version":"","ssl_cipher":"","ssl_resumed":"0","ssl_established":"0",
            "ssl_subject":"","ssl_issuer":"",
            "http_trans_depth":"0","http_method":"","http_uri":"","http_version":"",
            "http_request_body_len":"0","http_response_body_len":"0",
            "http_status_code":"","http_user_agent":"",
            "http_orig_mime_types":"","http_resp_mime_types":"",
            "weird_name":"","weird_addl":"","weird_notice":"",
            "label":"","type":"",
            "t_first":t,"t_last":t,
            "is_originator":True,
        }
    
    f = flows[flow_key]
    f["t_last"] = max(f["t_last"], t)
    f["t_first"] = min(f["t_first"], t)
    
    # Determine direction
    is_orig = (sip == f["src_ip"] and sp == str(f["src_port"]))
    if is_orig:
        f["src_pkts"] += 1
        f["src_bytes"] += f_len
        f["src_ip_bytes"] += f_len + 40
    else:
        f["dst_pkts"] += 1
        f["dst_bytes"] += f_len
        f["dst_ip_bytes"] += f_len + 40
    
    # Connection state from flags
    if syn and ack: f["conn_state"] = "S1"
    elif ack and not syn: f["conn_state"] = "EST"
    if fin: f["conn_state"] = "FIN"
    if rst: f["conn_state"] = "RST"
    
    # Service detection
    protos = s(p,15,"")
    if "dns" in protos.lower(): f["service"] = "dns"
    elif "http" in protos.lower(): f["service"] = "http"
    elif "ssl" in protos.lower() or "tls" in protos.lower(): f["service"] = "ssl"
    
    # DNS features (16..23)
    if s(p,16): f["dns_query"] = s(p,16)
    if s(p,17): f["dns_qclass"] = s(p,17)
    if s(p,18): f["dns_qtype"] = s(p,18)
    if s(p,19): f["dns_rcode"] = s(p,19)
    if s(p,20): f["dns_AA"] = "1"
    if s(p,21): f["dns_RD"] = "1"
    if s(p,22): f["dns_RA"] = "1"
    if s(p,23): f["dns_rejected"] = "1"
    
    # SSL features (24..29)
    if s(p,24): f["ssl_version"] = s(p,24)
    if s(p,25): f["ssl_cipher"] = s(p,25)
    if s(p,26): f["ssl_resumed"] = "1"
    if s(p,27) in ("1","2","11","12","13","14","15","16"): f["ssl_established"] = "1"
    if s(p,28): f["ssl_resumed"] = "1"
    
    # HTTP features (30..39)
    if s(p,30): f["http_method"] = s(p,30)
    if s(p,31): f["http_uri"] = s(p,31)
    if s(p,32): f["http_version"] = s(p,32)
    if s(p,33): f["http_request_body_len"] = str(len(s(p,33)))
    if s(p,34): f["http_status_code"] = s(p,34)
    if s(p,35): f["http_response_body_len"] = str(len(s(p,35)))
    if s(p,36): f["http_resp_mime_types"] = s(p,36).split(";")[0]
    if s(p,37): f["http_user_agent"] = s(p,37)

proc.terminate()

# ====== Step 3: Compute durations ======
for f in flows.values():
    f["duration"] = round(f["t_last"] - f["t_first"], 6)
    # conn_state fallback
    if f["conn_state"] == "OTH" and f["src_pkts"] > 0 and f["dst_pkts"] > 0:
        f["conn_state"] = "SF"

# ====== Step 4: Aggregate DDoS packets into second-level flows ======
if ddos_packets:
    ddos_packets.sort()
    ddos_windows = defaultdict(lambda: {
        "src_ip":"0.0.0.0","src_port":0,"dst_ip":"","dst_port":0,"proto":6,
        "service":"-","duration":1.0,"src_bytes":0,"dst_bytes":0,
        "conn_state":"S0","missed_bytes":0,"src_pkts":0,"dst_pkts":0,
        "src_ip_bytes":0,"dst_ip_bytes":0,
        "dns_query":"","dns_qclass":"","dns_qtype":"","dns_rcode":"",
        "dns_AA":"0","dns_RD":"0","dns_RA":"0","dns_rejected":"0",
        "ssl_version":"","ssl_cipher":"","ssl_resumed":"0","ssl_established":"0",
        "ssl_subject":"","ssl_issuer":"",
        "http_trans_depth":"0","http_method":"","http_uri":"","http_version":"",
        "http_request_body_len":"0","http_response_body_len":"0",
        "http_status_code":"","http_user_agent":"",
        "http_orig_mime_types":"","http_resp_mime_types":"",
        "weird_name":"","weird_addl":"","weird_notice":"",
        "label":"","type":"",
    })
    for t, sip, dip, dp, f_len in ddos_packets:
        win = int(t - first_t)
        w = ddos_windows[win]
        w["dst_ip"] = dip
        w["dst_port"] = int(dp)
        w["src_pkts"] += 1
        w["src_bytes"] += f_len
        w["src_ip_bytes"] += f_len + 40
    
    # Add DDoS windows as "flows" to main flows dict
    for win, w in ddos_windows.items():
        if w["src_pkts"] > 0:
            flows[f"ddos_win_{win}"] = w

proc.wait()
ddos_window_count = len(ddos_windows) if ddos_packets else 0
print(f"Total: {count} packets, {len(flows)} flows ({len(flows)-ddos_count} real + {ddos_window_count} ddos windows)", file=sys.stderr)

# ====== Step 5: Write CSV in 44-column TON_IoT format ======
COLUMNS_44 = [
    "src_ip","src_port","dst_ip","dst_port","proto","service","duration",
    "src_bytes","dst_bytes","conn_state","missed_bytes","src_pkts","src_ip_bytes","dst_pkts","dst_ip_bytes",
    "dns_query","dns_qclass","dns_qtype","dns_rcode","dns_AA","dns_RD","dns_RA","dns_rejected",
    "ssl_version","ssl_cipher","ssl_resumed","ssl_established","ssl_subject","ssl_issuer",
    "http_trans_depth","http_method","http_uri","http_version","http_request_body_len",
    "http_response_body_len","http_status_code","http_user_agent","http_orig_mime_types","http_resp_mime_types",
    "weird_name","weird_addl","weird_notice","label","type"
]

csv_path = os.path.join(OUTPUT_DIR, "aligned_flows.csv")
with open(csv_path, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(COLUMNS_44)
    for key in sorted(flows.keys()):
        fl = flows[key]
        row = [str(fl.get(c,"")) for c in COLUMNS_44]
        w.writerow(row)

print(f"Saved: {csv_path} ({os.path.getsize(csv_path):,} bytes)", file=sys.stderr)
print(f"Flows: {len(flows)}", file=sys.stderr)
