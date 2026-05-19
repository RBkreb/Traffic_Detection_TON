#!/usr/bin/env python3
"""Apply XGBoost to Zeek-extracted flows. Uses FULL 33 features (no chi2)."""
import numpy as np, pandas as pd, json, sys, os
from sklearn.preprocessing import MinMaxScaler, LabelEncoder
import xgboost as xgb

WORK_DIR = '/windows/d/hermesPR/Traffic_Detect'
FLOWS_CSV = sys.argv[1] if len(sys.argv) > 1 else f'{WORK_DIR}/eval/output/toniot_v5.csv'
OUT_DIR = sys.argv[2] if len(sys.argv) > 2 else f'{WORK_DIR}/eval/output/'
MODEL_PATH = sys.argv[3] if len(sys.argv) > 3 else f'{WORK_DIR}/models/xgboost_full33_model.json'

# Load training meta
with open(f'{WORK_DIR}/processed_data/meta.json') as f:
    meta = json.load(f)
feature_cols_33 = [c.lstrip('\ufeff') for c in meta['feature_cols']]
CLASS_NAMES = ['backdoor','ddos','dos','injection','mitm','normal','password','ransomware','scanning','xss']

# Load model
model = xgb.Booster()
model.load_model(MODEL_PATH)

# Load flows
print(f"Loading: {FLOWS_CSV}")
df = pd.read_csv(FLOWS_CSV, low_memory=False)
df.columns = [c.lstrip('\ufeff') for c in df.columns]
print(f"  {len(df)} flows")

# Drop excluded columns
EXCLUDED = ['src_ip','dst_ip','dns_query','http_uri','http_user_agent','ssl_subject','ssl_issuer','weird_name','weird_addl','weird_notice']
for col in list(df.columns):
    if any(exc in col for exc in EXCLUDED):
        df.drop(columns=[col], errors='ignore', inplace=True)

available = [c for c in feature_cols_33 if c in df.columns]
df = df[available]
print(f"  {len(df.columns)} features, {len(df)} rows")

# Label encode categoricals
cat_cols = ['proto','service','conn_state','dns_qclass','dns_qtype','dns_rcode',
            'dns_AA','dns_RD','dns_RA','dns_rejected','ssl_version','ssl_cipher',
            'ssl_resumed','ssl_established','http_trans_depth','http_method','http_version',
            'http_orig_mime_types','http_resp_mime_types']
for col in cat_cols:
    if col in df.columns:
        df[col] = df[col].fillna('-').astype(str)
        df[col] = LabelEncoder().fit_transform(df[col])

# Numeric
for col in ['src_port','dst_port','duration','src_bytes','dst_bytes','missed_bytes',
            'src_pkts','src_ip_bytes','dst_pkts','dst_ip_bytes','http_request_body_len',
            'http_response_body_len','http_status_code']:
    if col in df.columns:
        df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)

# MinMaxScaler
X = df.values.astype(float)
X_s = MinMaxScaler().fit_transform(np.abs(X))
print(f"  Feature matrix: {X_s.shape}")

# Predict (all features, no chi2)
y_pred = model.predict(xgb.DMatrix(X_s)).astype(int)
df['predicted'] = y_pred
df['predicted_label'] = [CLASS_NAMES[i] for i in y_pred]

# Distribution
print("\n=== Classification (33 features, no chi2) ===")
for i, name in enumerate(CLASS_NAMES):
    cnt = (y_pred==i).sum()
    print(f"  {name:12s}: {cnt:8d} flows ({100*cnt/len(df):5.1f}%)")

# Save
out = os.path.join(OUT_DIR, 'classified_full33.csv')
df.to_csv(out, index=False)
print(f"\nSaved: {out}")

summary = {'total':len(df), 'distribution':{CLASS_NAMES[i]:int((y_pred==i).sum()) for i in range(10)}}
with open(os.path.join(OUT_DIR,'classification_full33.json'),'w') as f:
    json.dump(summary, f, indent=2)
