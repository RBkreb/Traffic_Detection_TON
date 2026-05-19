#!/usr/bin/env python3
"""
Zeek logs → TON_IoT 44-column format merger.
Uses Zeek's uid to correctly pair conn + http records.
Outputs CSV ready for the training preprocessing pipeline.
"""
import csv, sys, os
from collections import defaultdict

LOG_DIR = sys.argv[1] if len(sys.argv) > 1 else "/tmp/zeek_out"
OUTPUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/toniot_zeek_features.csv"

# --- Read conn.log ---
conn_fields = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents".split()
conns = {}
with open(f"{LOG_DIR}/conn.log") as f:
    reader = csv.DictReader((l for l in f if not l.startswith('#')), 
                            fieldnames=conn_fields, delimiter='\t')
    for row in reader:
        uid = row.get('uid', '').strip()
        if uid:
            conns[uid] = row

print(f"conn.log: {len(conns)} connections", file=sys.stderr)

# --- Read http.log ---
http_fields = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p trans_depth method host uri referrer version user_agent origin request_body_len response_body_len status_code status_msg info_code info_msg tags username password proxied orig_fuids orig_filenames orig_mime_types resp_fuids resp_filenames resp_mime_types".split()
https = defaultdict(list)
with open(f"{LOG_DIR}/http.log") as f:
    reader = csv.DictReader((l for l in f if not l.startswith('#')),
                            fieldnames=http_fields, delimiter='\t')
    for row in reader:
        uid = row.get('uid', '').strip()
        if uid:
            https[uid].append(row)

print(f"http.log: {sum(len(v) for v in https.values())} HTTP transactions, {len(https)} connections", file=sys.stderr)

# --- Merge into 44-column TON_IoT format ---
TONIOT_COLUMNS = [
    "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service", "duration",
    "src_bytes", "dst_bytes", "conn_state", "missed_bytes", "src_pkts", "src_ip_bytes",
    "dst_pkts", "dst_ip_bytes",
    "dns_query", "dns_qclass", "dns_qtype", "dns_rcode", "dns_AA", "dns_RD",
    "dns_RA", "dns_rejected",
    "ssl_version", "ssl_cipher", "ssl_resumed", "ssl_established", "ssl_subject", "ssl_issuer",
    "http_trans_depth", "http_method", "http_uri", "http_version", "http_request_body_len",
    "http_response_body_len", "http_status_code", "http_user_agent",
    "http_orig_mime_types", "http_resp_mime_types",
    "weird_name", "weird_addl", "weird_notice", "label", "type"
]

DEFAULTS = {
    "proto": "tcp", "service": "-", "duration": "0.0",
    "src_bytes": "0", "dst_bytes": "0", "conn_state": "OTH",
    "missed_bytes": "0", "src_pkts": "0", "src_ip_bytes": "0",
    "dst_pkts": "0", "dst_ip_bytes": "0",
    "dns_query": "-", "dns_qclass": "0", "dns_qtype": "0", "dns_rcode": "0",
    "dns_AA": "-", "dns_RD": "-", "dns_RA": "-", "dns_rejected": "-",
    "ssl_version": "-", "ssl_cipher": "-", "ssl_resumed": "-", "ssl_established": "-",
    "ssl_subject": "-", "ssl_issuer": "-",
    "http_trans_depth": "0", "http_method": "-", "http_uri": "-", "http_version": "-",
    "http_request_body_len": "0", "http_response_body_len": "0",
    "http_status_code": "0", "http_user_agent": "-",
    "http_orig_mime_types": "-", "http_resp_mime_types": "-",
    "weird_name": "-", "weird_addl": "-", "weird_notice": "-",
    "label": "", "type": "",
}

rows_written = 0
with open(OUTPUT, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(TONIOT_COLUMNS)
    
    for uid, c in conns.items():
        row = dict(DEFAULTS)
        
        # Map conn fields
        row["src_ip"] = c.get("id.orig_h", "0.0.0.0")
        row["src_port"] = c.get("id.orig_p", "0")
        row["dst_ip"] = c.get("id.resp_h", "0.0.0.0")
        row["dst_port"] = c.get("id.resp_p", "0")
        row["proto"] = c.get("proto", "tcp")
        row["service"] = c.get("service", "-")
        dur = c.get("duration", "0.0")
        row["duration"] = dur if dur and dur != "-" else "0.0"
        row["src_bytes"] = c.get("orig_bytes", "0") or "0"
        row["dst_bytes"] = c.get("resp_bytes", "0") or "0"
        row["conn_state"] = c.get("conn_state", "OTH")
        row["missed_bytes"] = c.get("missed_bytes", "0") or "0"
        row["src_pkts"] = c.get("orig_pkts", "0") or "0"
        row["src_ip_bytes"] = c.get("orig_ip_bytes", "0") or "0"
        row["dst_pkts"] = c.get("resp_pkts", "0") or "0"
        row["dst_ip_bytes"] = c.get("resp_ip_bytes", "0") or "0"
        
        # If this flow has HTTP transactions, use the first one
        if uid in https and https[uid]:
            h = https[uid][0]
            row["http_trans_depth"] = h.get("trans_depth", "0") or "0"
            row["http_method"] = h.get("method", "-") or "-"
            uri = h.get("uri", "-")
            row["http_uri"] = uri[:500] if uri else "-"
            row["http_version"] = h.get("version", "-") or "-"
            row["http_request_body_len"] = h.get("request_body_len", "0") or "0"
            row["http_response_body_len"] = h.get("response_body_len", "0") or "0"
            row["http_status_code"] = h.get("status_code", "0") or "0"
            ua = h.get("user_agent", "-")
            row["http_user_agent"] = ua[:200] if ua else "-"
            row["http_orig_mime_types"] = h.get("orig_mime_types", "-") or "-"
            row["http_resp_mime_types"] = h.get("resp_mime_types", "-") or "-"
        
        writer.writerow([row.get(c, DEFAULTS.get(c, "")) for c in TONIOT_COLUMNS])
        rows_written += 1

print(f"Merged: {rows_written} rows → {OUTPUT} ({os.path.getsize(OUTPUT):,} bytes)", file=sys.stderr)
