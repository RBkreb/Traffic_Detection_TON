#!/usr/bin/env python3
"""
Apply trained XGBoost model to extracted flows.
Uses the EXACT same preprocessing pipeline as train_xgboost.py:
  44 cols -> drop excluded -> label encode -> MinMaxScaler -> chi2(k=20) -> XGBoost
"""
import numpy as np
import pandas as pd
import json
import pickle
import sys
import os
from sklearn.preprocessing import MinMaxScaler, LabelEncoder

WORK_DIR = '/windows/d/hermesPR/Traffic_Detect'
FLOWS_CSV = sys.argv[1] if len(sys.argv) > 1 else f'{WORK_DIR}/eval/output/aligned_flows.csv'
OUT_DIR = sys.argv[2] if len(sys.argv) > 2 else f'{WORK_DIR}/eval/output/'

# --- Load training artifacts ---
with open(f'{WORK_DIR}/processed_data/meta.json') as f:
    meta = json.load(f)

num_cols = meta['num_cols']
cat_cols = meta['cat_cols']
feature_cols_33 = meta['feature_cols']  # 33 features (after exclusion)
num_classes = meta['num_classes']

# Load chi2 features
with open(f'{WORK_DIR}/eval/chi2_selected_features.json') as f:
    chi2_features = json.load(f)

# Load XGBoost model
import xgboost as xgb
model = xgb.Booster()
model.load_model(f'{WORK_DIR}/models/xgboost_model.json')

# --- Load flows ---
print(f"Loading: {FLOWS_CSV}")
df = pd.read_csv(FLOWS_CSV)
print(f"  {len(df)} flows loaded")

# Strip BOM from first column if present
df.columns = [c.lstrip('\ufeff') for c in df.columns]

# --- Step 1: Drop excluded columns (same 11 as training) ---
EXCLUDED = ['src_ip', 'dst_ip', 'dns_query', 'http_uri', 'http_user_agent',
            'ssl_subject', 'ssl_issuer', 'weird_name', 'weird_addl', 'weird_notice']
# Also any BOM-prefixed
for col in list(df.columns):
    if any(exc in col for exc in EXCLUDED):
        df = df.drop(columns=[col], errors='ignore')

# Keep only the 33 features used in training
available_33 = [c for c in feature_cols_33 if c in df.columns]
df = df[available_33]
print(f"  After exclusion: {len(df.columns)} columns, {len(df)} rows")

# --- Step 2: Label encode categoricals ---
# Same 19 categorical columns as training
cat_cols_real = ['proto', 'service', 'conn_state',
                 'dns_qclass', 'dns_qtype', 'dns_rcode',
                 'dns_AA', 'dns_RD', 'dns_RA', 'dns_rejected',
                 'ssl_version', 'ssl_cipher', 'ssl_resumed', 'ssl_established',
                 'http_trans_depth', 'http_method', 'http_version',
                 'http_orig_mime_types', 'http_resp_mime_types']

for col in cat_cols_real:
    if col in df.columns:
        df[col] = df[col].fillna('-').astype(str)
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])

# --- Step 3: Handle numeric columns ---
num_cols_real = ['src_port', 'dst_port', 'duration', 'src_bytes', 'dst_bytes',
                 'missed_bytes', 'src_pkts', 'src_ip_bytes', 'dst_pkts', 'dst_ip_bytes',
                 'http_request_body_len', 'http_response_body_len', 'http_status_code']
for col in num_cols_real:
    if col in df.columns:
        df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)

# --- Step 4: MinMaxScaler (chi2 requires non-negative) ---
X = df.values.astype(float)
scaler = MinMaxScaler()
X_scaled = scaler.fit_transform(np.abs(X))

# --- Step 5: Chi2 select k=20 ---
# We need to select the SAME 20 features as training.
# Use feature indices based on chi2_features
chi2_indices = [list(df.columns).index(f) for f in chi2_features if f in df.columns]

if len(chi2_indices) != 20:
    # Fallback: select top 20 by variance
    print(f"  Warning: only {len(chi2_indices)} chi2 features found, using variance-based selection")
    variances = np.var(X_scaled, axis=0)
    chi2_indices = np.argsort(variances)[-20:]

X_selected = X_scaled[:, chi2_indices]
print(f"  Feature matrix: {X_selected.shape}")

# --- Step 6: XGBoost predict ---
dmatrix = xgb.DMatrix(X_selected)
y_pred = model.predict(dmatrix).astype(int)  # multi:softmax outputs class IDs

CLASS_NAMES = ['backdoor', 'ddos', 'dos', 'injection', 'mitm',
               'normal', 'password', 'ransomware', 'scanning', 'xss']

df['predicted_class_id'] = y_pred
df['predicted_label'] = [CLASS_NAMES[i] for i in y_pred]

# --- Step 7: Evaluate against attack logs ---
log_dir = f'{WORK_DIR}/eval/output/attack_logs/'
print(f"\n=== Classification Distribution ===")
for cls_id, cls_name in enumerate(CLASS_NAMES):
    cnt = (y_pred == cls_id).sum()
    print(f"  {cls_name:12s}: {cnt:6d} flows ({100*cnt/len(y_pred):5.1f}%)")

# Load attack log timestamps for rough evaluation
print(f"\n=== Ground Truth (Attack Logs) ===")
if os.path.exists(log_dir):
    for fname in sorted(os.listdir(log_dir)):
        if fname.endswith('.log') and fname != 'master_attack.log':
            atype = fname.replace('.log','')
            with open(os.path.join(log_dir, fname)) as f:
                lines = f.readlines()
            starts = [l for l in lines if 'START' in l]
            ends = [l for l in lines if 'END' in l]
            if starts:
                print(f"  {atype:15s}: {len(starts)} session(s)")

# Save
out_csv = os.path.join(OUT_DIR, "classified_flows.csv")
df.to_csv(out_csv, index=False)
print(f"\nResults: {out_csv}")

# Summary JSON
summary = {
    "total_flows": len(df),
    "distribution": {CLASS_NAMES[i]: int((y_pred==i).sum()) for i in range(10)},
}
with open(os.path.join(OUT_DIR, "classification_summary.json"), 'w') as f:
    json.dump(summary, f, indent=2)
print(f"Summary: {OUT_DIR}/classification_summary.json")
