#!/usr/bin/env python3
"""
Time-window Classifier
Combines sliding window stats + payload features to classify each window.
Detects: DDoS (pkt rate), DoS (conn rate), Ransomware (C2 bursts),
         plus HTTP attacks (payload) and Scanning (port diversity).
"""
import csv, json, sys, os
from collections import Counter, defaultdict

WINDOW_CSV = sys.argv[1] if len(sys.argv) > 1 else '/windows/d/hermesPR/Traffic_Detect/eval/output/window_features.csv'
LOG_DIR = sys.argv[2] if len(sys.argv) > 2 else '/windows/d/hermesPR/Traffic_Detect/eval/output/attack_logs/'
OUT_DIR = sys.argv[3] if len(sys.argv) > 3 else '/windows/d/hermesPR/Traffic_Detect/eval/output/'

CLASSES = ['backdoor','ddos','dos','injection','mitm',
           'normal','password','ransomware','scanning','xss']

windows = []
with open(WINDOW_CSV) as f:
    for row in csv.DictReader(f):
        for k in row:
            if k not in ('window_id','start_time'):
                try: row[k] = float(row[k])
                except: pass
        windows.append(row)

print(f"Loaded {len(windows)} time windows")

def classify_window(w):
    scores = {c: 0 for c in CLASSES}
    pkts = w['pkt_count']
    
    # === Time-window attack signatures ===
    
    # DDoS: massive packet rate (>50K pps), all TCP, many unique src IPs (rand-source)
    if pkts > 50000 and w['tcp_ratio'] > 0.9:
        scores['ddos'] += 8
        if w['unique_src_ips'] > 50000:
            scores['ddos'] += 5  # --rand-source creates massive unique IPs
        if w['unique_src_ips'] > 100000:
            scores['ddos'] += 3  # extreme DDoS
        if w['http_requests'] == 0:
            scores['ddos'] += 2  # pure flood, no HTTP
    
    # DoS: moderate-high packet rate (2K-50K), many connections, some HTTP
    if 2000 < pkts <= 50000 and w['tcp_ratio'] > 0.8:
        scores['dos'] += 5
    if 5000 < pkts <= 50000:
        scores['dos'] += 2
    
    # Scanning: moderate traffic, many unique dst ports
    if 5 < pkts < 500 and w['unique_dst_ports'] > 5:
        scores['scanning'] += 5
    if w['rst_count'] > 0 and w['unique_dst_ports'] > 3:
        scores['scanning'] += 3

    # Ransomware: periodic C2 beacons: moderate HTTP, high request body entropy
    if 10 < pkts < 200 and w['http_requests'] > 5 and w['req_body_sum'] > 0:
        scores['ransomware'] += 4
    # C2 beacon burst pattern: spikes in HTTP with body data
    if w['http_requests'] > 3 and w['req_body_sum'] > 200:
        scores['ransomware'] += 3
    
    # MitM: ARP traffic pattern (non-TCP/UDP packets)
    if w['has_arp_clue']:
        scores['mitm'] += 5
    
    # === Payload feature scores (from mitmproxy) ===
    if w['sqli_score'] > 0:
        scores['injection'] += min(5, w['sqli_score'])
    if w['xss_score'] > 0:
        scores['xss'] += min(5, w['xss_score'])
    if w['cmd_score'] > 0:
        scores['backdoor'] += min(5, w['cmd_score'])
    if w['brute_score'] > 0:
        scores['password'] += min(5, w['brute_score'])
    
    # HTTP errors suggest attack probing
    if w['http_errors'] > 0:
        scores['scanning'] += 1
        scores['injection'] += 1
    
    # === Normal traffic: low-moderate HTTP, no attack patterns ===
    if all(v == 0 for v in scores.values()):
        if w['http_requests'] > 0 and pkts < 500:
            scores['normal'] = 5
        elif pkts < 10:
            scores['normal'] = 3  # quiet period
        else:
            scores['normal'] = 1  # unknown pattern, default to normal
    
    best = max(scores, key=scores.get)
    return best, scores

# Classify
results = []
for w in windows:
    pred, scores = classify_window(w)
    results.append({**{k: w[k] for k in ('window_id','start_time','pkt_count','http_requests')},
                    'predicted': pred, 'scores': scores})

# Summary
print("\n=== 时间窗口分类结果 ===")
counts = Counter(r['predicted'] for r in results)
for cls in CLASSES:
    cnt = counts.get(cls, 0)
    bar = '█' * min(cnt, 30)
    print(f"  {cls:12s}: {cnt:4d} windows  {bar}")

# Show attack windows
print("\n=== 攻击窗口详情 (前40个) ===")
shown = 0
for r in results:
    if r['predicted'] != 'normal' and shown < 40:
        print(f"  W{int(r['window_id']):4d}  t={float(r['start_time']):7.1f}s  {r['predicted']:12s}  pkts={int(r['pkt_count']):>8d}  http={int(r['http_requests'])}")
        shown += 1

# Compare with attack logs
print("\n=== 与攻击日志对照 ===")
if os.path.exists(LOG_DIR):
    for fname in sorted(os.listdir(LOG_DIR)):
        if fname.endswith('.log') and fname != 'master_attack.log':
            atype = fname.replace('.log', '')
            with open(os.path.join(LOG_DIR, fname)) as f:
                has_start = any('START' in l for l in f)
            pred_cnt = counts.get(atype, 0)
            status = '✅' if pred_cnt > 0 else '⚠️'
            if has_start:
                print(f"  {status} {atype:15s}: 检测{pred_cnt:4d}窗口")

# Metrics
attack_windows = [r for r in results if r['predicted'] != 'normal']
normal_windows = [r for r in results if r['predicted'] == 'normal']
print(f"\n=== 检测性能 (共{len(windows)}窗口) ===")
print(f"  攻击窗口: {len(attack_windows)} ({100*len(attack_windows)/len(windows):.1f}%)")
print(f"  正常窗口: {len(normal_windows)} ({100*len(normal_windows)/len(windows):.1f}%)")

# Previously missed classes
for cls in ['ddos','dos','ransomware']:
    cnt = counts.get(cls, 0)
    tag = '✅ 新增!' if cnt > 0 else '⚠️'
    print(f"  {tag} {cls}: {cnt} 窗口 (之前协议+载荷均为0)")

with open(os.path.join(OUT_DIR, 'window_classification.json'), 'w') as f:
    json.dump({'total_windows': len(windows), 'distribution': dict(counts)}, f, indent=2)
print(f"\n结果: {OUT_DIR}/window_classification.json")
