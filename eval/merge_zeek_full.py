#!/usr/bin/env python3
"""Zeek logs → TON_IoT 44-column merger (full: conn+dns+http+ssl+weird)"""
import csv, sys, os
from collections import defaultdict

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/tmp/zeek_out"
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/toniot_zeek_full.csv"

def read_zeek_log(path, fields_str):
    fields = fields_str.strip().split()
    records = {}
    with open(path) as f:
        for line in f:
            if line.startswith('#'): continue
            parts = line.strip().split('\t')
            if len(parts) < 5: continue
            row = dict(zip(fields, parts))
            uid = row.get('uid', '').strip()
            if uid: records[uid] = row
    return records

# Read all logs
conn = read_zeek_log(f"{LOG_DIR}/conn.log",
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state missed_bytes orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes")
dns = read_zeek_log(f"{LOG_DIR}/dns.log",
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id rtt query qclass qclass_name qtype qtype_name rcode rcode_name AA TC RD RA Z answers TTLs rejected")
http = read_zeek_log(f"{LOG_DIR}/http.log",
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p trans_depth method host uri version user_agent request_body_len response_body_len status_code orig_mime_types resp_mime_types")
ssl = read_zeek_log(f"{LOG_DIR}/ssl.log",
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p version cipher curve server_name resumed last_alert next_protocol established")

print(f"conn:{len(conn)} dns:{len(dns)} http:{len(http)} ssl:{len(ssl)}", file=sys.stderr)

# 44 columns
COLS = "src_ip src_port dst_ip dst_port proto service duration src_bytes dst_bytes conn_state missed_bytes src_pkts src_ip_bytes dst_pkts dst_ip_bytes dns_query dns_qclass dns_qtype dns_rcode dns_AA dns_RD dns_RA dns_rejected ssl_version ssl_cipher ssl_resumed ssl_established ssl_subject ssl_issuer http_trans_depth http_method http_uri http_version http_request_body_len http_response_body_len http_status_code http_user_agent http_orig_mime_types http_resp_mime_types weird_name weird_addl weird_notice label type".split()

with open(OUTPUT, "w", newline="") as f:
    w = csv.writer(f); w.writerow(COLS)
    count = 0
    for uid, c in conn.items():
        row = dict.fromkeys(COLS, "-")
        row.update({"duration":"0.0","missed_bytes":"0","http_request_body_len":"0","http_response_body_len":"0"})
        
        # conn
        row["src_ip"]=c.get("id.orig_h",""); row["src_port"]=c.get("id.orig_p","0")
        row["dst_ip"]=c.get("id.resp_h",""); row["dst_port"]=c.get("id.resp_p","0")
        row["proto"]=c.get("proto","tcp"); row["service"]=c.get("service","-")
        row["duration"]=c.get("duration","0.0") or "0.0"
        row["src_bytes"]=c.get("orig_bytes","0") or "0"; row["dst_bytes"]=c.get("resp_bytes","0") or "0"
        row["conn_state"]=c.get("conn_state","OTH"); row["missed_bytes"]=c.get("missed_bytes","0") or "0"
        row["src_pkts"]=c.get("orig_pkts","0") or "0"; row["src_ip_bytes"]=c.get("orig_ip_bytes","0") or "0"
        row["dst_pkts"]=c.get("resp_pkts","0") or "0"; row["dst_ip_bytes"]=c.get("resp_ip_bytes","0") or "0"
        
        # DNS
        if uid in dns:
            d = dns[uid]
            row["dns_query"]=d.get("query","-"); row["dns_qclass"]=d.get("qclass","0")
            row["dns_qtype"]=d.get("qtype","0"); row["dns_rcode"]=d.get("rcode","0")
            row["dns_AA"]="1" if d.get("AA")=="T" else "0"
            row["dns_RD"]="1" if d.get("RD")=="T" else "0"
            row["dns_RA"]="1" if d.get("RA")=="T" else "0"
            row["dns_rejected"]="1" if d.get("rejected")=="T" else "0"
        
        # SSL
        if uid in ssl:
            s = ssl[uid]
            row["ssl_version"]=s.get("version","-"); row["ssl_cipher"]=s.get("cipher","-")
            row["ssl_resumed"]="1" if s.get("resumed")=="T" else "0"
            row["ssl_established"]="1" if s.get("established")=="T" else "0"
            row["ssl_subject"]=s.get("server_name","-") or "-"
        
        # HTTP
        if uid in http:
            h = http[uid]
            row["http_trans_depth"]=h.get("trans_depth","0") or "0"
            row["http_method"]=h.get("method","-"); row["http_uri"]=(h.get("uri","-") or "-")[:500]
            row["http_version"]=h.get("version","-")
            row["http_request_body_len"]=h.get("request_body_len","0") or "0"
            row["http_response_body_len"]=h.get("response_body_len","0") or "0"
            row["http_status_code"]=h.get("status_code","0") or "0"
            row["http_user_agent"]=(h.get("user_agent","-") or "-")[:200]
            row["http_orig_mime_types"]=h.get("orig_mime_types","-") or "-"
            row["http_resp_mime_types"]=h.get("resp_mime_types","-") or "-"
        
        w.writerow([row.get(c,"-") for c in COLS])
        count += 1

print(f"Merged: {count} rows → {OUTPUT} ({os.path.getsize(OUTPUT):,} bytes)", file=sys.stderr)
