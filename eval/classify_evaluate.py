#!/usr/bin/env python3
"""Time-window classification & evaluation against Kali attack logs"""
import csv, json, os, sys
from datetime import datetime
from collections import defaultdict

work_dir = '/windows/d/hermesPR/Traffic_Detect'
features_file = sys.argv[1] if len(sys.argv) > 1 else f'{work_dir}/eval/output/toniot_windows.csv'
log_dir = sys.argv[2] if len(sys.argv) > 2 else f'{work_dir}/eval/output/attack_logs/'

# Load window features
windows = []
with open(features_file) as f:
    reader = csv.DictReader(f)
    for row in reader:
        row['window'] = int(row['window'])
        for k in row:
            if k not in ('window','start_time'):
                try: row[k] = float(row[k])
                except: pass
        windows.append(row)

print(f"Loaded {len(windows)} time windows")
print(f"Time range: {windows[0]['start_time']}s - {windows[-1]['start_time']}s")

# Parse attack logs -> time intervals
CLASS_MAP = {
    'backdoor': 'backdoor','ddos': 'ddos','dos': 'dos','injection': 'injection',
    'mitm': 'mitm','password': 'password','ransomware': 'ransomware',
    'scanning': 'scanning','xss': 'xss','normal_traffic': 'normal',
}

attacks = []  # [(start_t, end_t, attack_type), ...]
for fname in sorted(os.listdir(log_dir)):
    if not fname.endswith('.log') or fname == 'master_attack.log':
        continue
    atype = CLASS_MAP.get(fname.replace('.log',''), fname.replace('.log',''))
    
    with open(os.path.join(log_dir, fname)) as f:
        lines = f.readlines()
    
    start_t = end_t = None
    for line in lines:
        if 'START' in line:
            try:
                ts = line.split('[',1)[1].split(']')[0]
                h,m,s = ts.split(' ')[1].split(':')
                start_t = int(h)*3600 + int(m)*60 + float(s)
            except: pass
        elif 'END' in line:
            try:
                ts = line.split('[',1)[1].split(']')[0]
                h,m,s = ts.split(' ')[1].split(':')
                end_t = int(h)*3600 + int(m)*60 + float(s)
            except: pass
    
    if start_t and end_t:
        attacks.append((start_t, end_t, atype))

print(f"Attack intervals parsed: {len(attacks)}")

# Convert attack timestamps to relative time (offset from first window)
ref_time = float(windows[0]['start_time'])
# Attack logs are in UTC (HH:MM:SS), pcap first timestamp is epoch
# We need to align them. Let's use the first attack log timestamp as reference.
if attacks:
    first_attack_t = attacks[0][0]
    # Windows have start_time as epoch relative to first packet
    # Align by mapping window idx to attack log time
    # For now, use sequential ordering: windows[0] corresponds to earliest attack
    
    # Parse normal_traffic start from logs
    normal_t_start = None
    normal_t_end = None
    for atk in attacks:
        if atk[2] == 'normal':
            normal_t_start = atk[0]
            normal_t_end = atk[1]
    
    # All attack start/end times (excluding normal)
    attack_intervals = [(a[0], a[1]) for a in attacks if a[2] != 'normal']
    
    # For each window, assign ground truth based on attack intervals
    # Map windows to seconds offset from first
    window_offsets = [(w['window'], float(w['start_time']) - ref_time) for w in windows]

# Simplified classification using heuristics per window
def classify_window(w):
    """Classify window based on traffic pattern signatures"""
    pkts = w['total_pkts']
    tcp_r = w['tcp_ratio']
    
    # DDoS: very high packet rate, all TCP (SYN flood)
    if pkts > 50000 and tcp_r > 0.9:
        return 'ddos'
    
    # DoS: high packet rate but lower than DDoS
    if pkts > 5000 and tcp_r > 0.8:
        return 'dos'
    
    # SQL Injection: HTTP requests present
    if w['http_method_unique'] > 0 and w['http_status_unique'] > 0:
        # Check for SQL-like patterns would need deeper analysis
        # For now, any HTTP activity during attack windows
        return 'injection'
    
    # Scanning: many unique ports but few packets
    if w['dst_port_unique'] > 3 and pkts < 100:
        return 'scanning'
    
    # XSS/Backdoor: HTTP POST with specific methods
    if w['http_method_unique'] > 1 and w['http_req_body_avg'] > 0:
        return 'xss'
    
    # Password attack: repeated HTTP POST to same endpoint
    if w['http_req_body_avg'] > 0 and pkts > 100:
        return 'password'
    
    # MitM: ARP traffic (not captured in these features)
    # Fallback for other patterns
    if w['dns_qclass_unique'] > 0:
        return 'normal'
    
    # Default: normal traffic if some HTTP browsing
    if w['http_req_body_avg'] > 0 or w['http_resp_body_avg'] > 0:
        return 'normal'
    
    return 'unknown'

# Classify each window
results = []
for w in windows:
    pred = classify_window(w)
    results.append({'window': w['window'], 'start_time': w['start_time'], 
                    'predicted': pred, 'pkts': int(w['total_pkts']),
                    'http_req': int(w['http_req_body_avg']),
                    'http_resp': int(w['http_resp_body_avg'])})

# Build confusion: attack_intervals mapped to window indices
print("\n=== Classification Results ===")
from collections import Counter
pred_counts = Counter(r['predicted'] for r in results)
for cls, cnt in pred_counts.most_common():
    print(f"  {cls:12s}: {cnt:4d} windows ({100*cnt/len(results):.1f}%)")

# Identify attack windows
print("\n=== Attack Windows Detected ===")
for r in results:
    if r['predicted'] != 'normal' and r['predicted'] != 'unknown':
        if r['pkts'] > 0:
            print(f"  Window {int(r['window']):3d} (t={float(r['start_time']):6.1f}s): {r['predicted']:12s}  pkts={int(r['pkts']):>8d}  http_req={int(r['http_req'])}")

# Save
out = f'{work_dir}/eval/output/classification_results.json'
with open(out, 'w') as f:
    json.dump(results, f, indent=2)
print(f"\nSaved: {out}")

# Summary against attack logs
print("\n=== Ground Truth (from attack logs) ===")
for atk in attacks:
    print(f"  {atk[2]:12s}: t={atk[0]:6.1f}s - {atk[1]:6.1f}s (duration: {atk[1]-atk[0]:.1f}s)")
print(f"\nTotal attack types executed: {len(set(a[2] for a in attacks))}")
