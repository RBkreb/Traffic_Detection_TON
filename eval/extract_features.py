#!/usr/bin/env python3
"""Flow feature extractor: tshark -> TON_IoT features CSV (simplified, robust)"""
import subprocess, sys, csv, os
from collections import defaultdict

PCAP = sys.argv[1] if len(sys.argv) > 1 else "/tmp/captured_traffic.pcap"
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/toniot_features.csv"
MAX_FLOWS = int(sys.argv[3]) if len(sys.argv) > 3 else 0

# tshark per-packet field export
TSHARK_FLDS = [
    "ip.src","tcp.srcport","udp.srcport","ip.dst","tcp.dstport","udp.dstport",
    "ip.proto","frame.protocols","frame.len","ip.len","frame.time_epoch",
    "dns.qry.class","dns.qry.type","dns.flags.rcode",
    "dns.flags.authoritative","dns.flags.recdesired","dns.flags.recavail","dns.flags.checkdisable",
    "ssl.handshake.version","ssl.handshake.ciphersuite","ssl.handshake.session_id","ssl.handshake.type",
    "http.request.method","http.request.version","http.request.line",
    "http.response.code","http.content_type",
]

cmd = ["tshark","-r",PCAP,"-T","fields","-E","separator=|","-E","header=n","-E","quote=n"]
for f in TSHARK_FLDS:
    cmd += ["-e", f]

print(f"Running: {' '.join(cmd[:6])}...", file=sys.stderr)

proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

def safe(arr, idx, default=""):
    return arr[idx] if idx < len(arr) and arr[idx] else default

flows = {}
count = 0
for line in proc.stdout:
    count += 1
    if count % 100000 == 0:
        print(f"  {count} packets, {len(flows)} flows", file=sys.stderr)
    p = line.strip().split("|")
    if len(p) < 6:
        continue

    sip = safe(p,0,"0.0.0.0"); dport=safe(p,1,safe(p,2,"0"))
    dip = safe(p,3,"0.0.0.0"); sport=safe(p,4,safe(p,5,"0"))
    proto = safe(p,6,"6")
    if proto not in ("6","17"): continue

    key = f"{sip}:{sport}-{dip}:{dport}-{proto}"
    if key not in flows:
        flows[key] = {
            "src_ip":sip,"src_port":dport,"dst_ip":dip,"dst_port":sport,"proto":proto,
            "service":"-","duration":0,"src_bytes":0,"dst_bytes":0,"src_pkts":0,"dst_pkts":0,
            "dns_qclass":"","dns_qtype":"","dns_rcode":"",
            "dns_AA":"0","dns_RD":"0","dns_RA":"0","dns_rejected":"0",
            "ssl_version":"","ssl_cipher":"","ssl_resumed":"0","ssl_established":"0",
            "http_method":"","http_version":"",
            "http_request_body_len":0,"http_response_body_len":0,
            "http_status_code":"","http_resp_mime_types":"",
            "t_first":1e18,"t_last":0,"pkts":0,
        }
    f = flows[key]
    f["pkts"] += 1
    f["src_pkts"] += 1
    fl = int(safe(p,8,"0")); f["src_bytes"] += fl; f["src_ip_bytes"] = f["src_bytes"] + 40*f["pkts"]

    t = float(safe(p,10,"0")); 
    if t>0: f["t_first"]=min(f["t_first"],t); f["t_last"]=max(f["t_last"],t)

    prots = safe(p,7,"")
    if "dns" in prots: f["service"]="dns"
    elif "http" in prots: f["service"]="http"
    elif "ssl" in prots: f["service"]="ssl"

    # DNS (indices 11-17)
    if safe(p,11): f["dns_qclass"]=safe(p,11)
    if safe(p,12): f["dns_qtype"]=safe(p,12)
    if safe(p,13): f["dns_rcode"]=safe(p,13)
    if safe(p,14): f["dns_AA"]="1"
    if safe(p,15): f["dns_RD"]="1"
    if safe(p,16): f["dns_RA"]="1"
    if safe(p,17): f["dns_rejected"]="1"

    # SSL (18-21)
    if safe(p,18): f["ssl_version"]=safe(p,18)
    if safe(p,19): f["ssl_cipher"]=safe(p,19)
    if safe(p,20): f["ssl_resumed"]="1"
    if safe(p,21): f["ssl_established"]="1"

    # HTTP (22-26)
    if safe(p,22): f["http_method"]=safe(p,22)
    if safe(p,23): f["http_version"]=safe(p,23)
    if safe(p,24): f["http_request_body_len"]=len(safe(p,24))
    if safe(p,25): f["http_status_code"]=safe(p,25)
    if safe(p,26): f["http_resp_mime_types"]=safe(p,26).split(";")[0]

    if MAX_FLOWS and len(flows) >= MAX_FLOWS:
        break

proc.terminate()
print(f"Packets: {count}, Flows: {len(flows)}", file=sys.stderr)

# Duration
for f in flows.values():
    if f["t_last"]>f["t_first"]: f["duration"]=f["t_last"]-f["t_first"]

# Output (44-column format for compatibility, actual features are 20 chi2 subset)
COLS = [
    "src_ip","src_port","dst_ip","dst_port","proto","service","duration",
    "src_bytes","dst_bytes","conn_state","missed_bytes","src_pkts","src_ip_bytes","dst_pkts","dst_ip_bytes",
    "dns_query","dns_qclass","dns_qtype","dns_rcode","dns_AA","dns_RD","dns_RA","dns_rejected",
    "ssl_version","ssl_cipher","ssl_resumed","ssl_established","ssl_subject","ssl_issuer",
    "http_trans_depth","http_method","http_uri","http_version","http_request_body_len",
    "http_response_body_len","http_status_code","http_user_agent","http_orig_mime_types","http_resp_mime_types",
    "weird_name","weird_addl","weird_notice","label","type"
]

with open(OUTPUT,"w",newline="") as fh:
    w=csv.writer(fh); w.writerow(COLS)
    for k,fl in flows.items():
        row=[fl.get(c,"") if c in fl else "" for c in COLS]
        w.writerow(row)

print(f"Saved: {OUTPUT} ({os.path.getsize(OUTPUT):,} bytes, {len(flows)} flows)", file=sys.stderr)
