#!/usr/bin/env python3
"""
Payload-level attack classification using mitmproxy features.
Given the rich payload fingerprints, uses rule-based classification
that complements the protocol-level XGBoost results.
"""
import pandas as pd
import json
import sys
import os
from collections import Counter
from datetime import datetime

PAYLOAD_CSV = sys.argv[1] if len(sys.argv) > 1 else '/windows/d/hermesPR/Traffic_Detect/eval/output/payload_features.csv'
LOG_DIR = sys.argv[2] if len(sys.argv) > 2 else '/windows/d/hermesPR/Traffic_Detect/eval/output/attack_logs/'
OUT_DIR = sys.argv[3] if len(sys.argv) > 3 else '/windows/d/hermesPR/Traffic_Detect/eval/output/'

df = pd.read_csv(PAYLOAD_CSV)
print(f"Loaded {len(df)} HTTP flows with payload features")

CLASS_NAMES = ['backdoor', 'ddos', 'dos', 'injection', 'mitm',
               'normal', 'password', 'ransomware', 'scanning', 'xss']

def classify_payload(row):
    """Rule-based classification using payload fingerprints"""
    scores = {c: 0 for c in CLASS_NAMES}
    
    # SQL Injection indicators
    if row['has_sqli']:
        scores['injection'] += 3 + row['sqli_score']
    
    # XSS indicators
    if row['has_xss']:
        scores['xss'] += 3 + row['xss_score']
    
    # Command injection / backdoor indicators
    if row['has_cmd_inject']:
        scores['backdoor'] += 3 + row['cmd_score']
    
    # Brute force indicators
    if row['has_bruteforce']:
        scores['password'] += 3
        # Multiple POST to login = stronger brute force
        if row['method'] == 'POST' and 'login' in str(row['path']).lower():
            scores['password'] += 2
    
    # Network-level heuristics (from payload metadata)
    # Error responses suggest attack probing
    if row['is_error']:
        scores['scanning'] += 1
        scores['injection'] += 1
    
    # Redirects (302) suggest successful login or auth bypass
    if row['is_redirect'] and row['has_bruteforce']:
        scores['password'] += 1
    if row['is_redirect'] and row['has_sqli']:
        scores['injection'] += 1
    
    # Request body entropy — high entropy may indicate encoded payloads
    if row['body_entropy'] > 0.1 and row['req_body_len'] > 100:
        scores['ransomware'] += 1
    
    # URL entropy — unusual query strings
    if row['url_entropy'] > 0.5 and row['url_param_count'] > 2:
        scores['injection'] += 1
    
    # Normal traffic: no attack patterns
    if all(scores[c] == 0 for c in CLASS_NAMES):
        scores['normal'] = 5
    
    # Return best match
    best = max(scores, key=scores.get)
    return best, scores

# Classify each flow
results = []
for _, row in df.iterrows():
    pred, scores = classify_payload(row)
    results.append({
        'timestamp': row['timestamp'],
        'method': row['method'],
        'path': str(row['path'])[:60],
        'predicted': pred,
        'has_sqli': row['has_sqli'],
        'has_xss': row['has_xss'],
        'has_cmd': row['has_cmd_inject'],
        'has_brute': row['has_bruteforce'],
        'scores': scores,
    })

# Time-window the predictions
df['predicted'] = [r['predicted'] for r in results]

# Summary
print("\n=== 载荷特征分类结果 ===")
counts = Counter(r['predicted'] for r in results)
for cls in CLASS_NAMES:
    cnt = counts.get(cls, 0)
    bar = '█' * min(cnt, 40)
    print(f"  {cls:12s}: {cnt:4d} flows  {bar}")

# Per-attack type detected flows
print("\n=== 各攻击类型检测详情 ===")
attack_detected = [r for r in results if r['predicted'] != 'normal']
for r in attack_detected[:30]:
    print(f"  [{r['predicted']:12s}] {r['method']:4s} {r['path'][:55]}")

# Compare with attack logs
print("\n=== 与攻击日志对照 ===")
if os.path.exists(LOG_DIR):
    for fname in sorted(os.listdir(LOG_DIR)):
        if fname.endswith('.log') and fname != 'master_attack.log':
            atype = fname.replace('.log', '')
            with open(os.path.join(LOG_DIR, fname)) as f:
                lines = f.readlines()
            starts = sum(1 for l in lines if 'START' in l)
            pred_count = counts.get(atype, 0)
            status = '✅' if pred_count > 0 else '⚠️'
            print(f"  {status} {atype:15s}: 执行{starts}次 → 检测{pred_count}条")

# Detection performance
print("\n=== 检测性能 ===")
total_attacks = len(attack_detected)
total_normal = counts.get('normal', 0)
print(f"  总HTTP流: {len(df)}")
print(f"  检测为攻击: {total_attacks} ({100*total_attacks/len(df):.1f}%)")
print(f"  检测为正常: {total_normal} ({100*total_normal/len(df):.1f}%)")

# Attacks that were previously missed by protocol model
missed_before = ['injection', 'xss', 'backdoor', 'password']
detected_now = {c: counts.get(c, 0) for c in missed_before}
print(f"\n  之前协议模型漏检的4类:")
for c in missed_before:
    print(f"    {c:15s}: {detected_now[c]:4d} 条 (载荷特征{'捕获' if detected_now[c] > 0 else '仍缺失'})")

# Save
with open(os.path.join(OUT_DIR, 'payload_classification.json'), 'w') as f:
    json.dump({
        'total': len(df),
        'distribution': dict(counts),
        'detection_summary': f"{total_attacks}/{len(df)} attacks detected",
    }, f, indent=2, ensure_ascii=False)

print(f"\n结果已保存: {OUT_DIR}/payload_classification.json")
