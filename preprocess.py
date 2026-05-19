#!/usr/bin/env python3
"""
TON_IoT 数据预处理脚本
目标：Network 数据集（21万行 × 44列）
输出：train/val/test 特征张量 + 标签编码
"""

import csv
import numpy as np
from collections import Counter

# ============ 配置 ============
DATA_PATH = "TON_IoT/Train_Test_datasets/Train_Test_Network_dataset/train_test_network.csv"
OUTPUT_DIR = "processed_data"

# 排除的高基数/无用特征列
EXCLUDE_COLS = {
    'src_ip', 'dst_ip',        # IP地址，高基数，无语义
    'dns_query',               # DNS查询，高基数
    'http_uri',                # URI，高基数
    'http_user_agent',         # User-Agent，高基数
    'ssl_subject', 'ssl_issuer',  # 证书，高基数
    'weird_name', 'weird_addl', 'weird_notice',  # 异常信息，高基数
}

# 类别特征（需 LabelEncoding）
CAT_COLS = {'proto', 'service', 'conn_state',
            'dns_qclass', 'dns_qtype', 'dns_rcode',
            'dns_AA', 'dns_RD', 'dns_RA', 'dns_rejected',
            'ssl_version', 'ssl_cipher', 'ssl_resumed', 'ssl_established',
            'http_method', 'http_version', 'http_status_code',
            'http_orig_mime_types', 'http_resp_mime_types'}

# 类别映射
LABEL_COL = 'label'  # 0/1 二分类
TYPE_COL = 'type'    # 多分类标签

# ============ 第一遍：读取全部数据 + 统计 ============
print("=== 第一遍：读取数据 ===")
rows = []
headers = None

with open(DATA_PATH, newline='', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    headers = reader.fieldnames
    for row in reader:
        rows.append(row)

print(f"总行数: {len(rows)}")
print(f"总列数: {len(headers)}")

# 统计 label 分布
label_counter = Counter(row[LABEL_COL] for row in rows)
type_counter = Counter(row[TYPE_COL] for row in rows)
print(f"\nlabel 分布: {dict(label_counter)}")
print(f"\ntype 分布:")
for k, v in sorted(type_counter.items(), key=lambda x: -x[1]):
    print(f"  {k}: {v}")

# ============ 特征列筛选 ============
all_cols = set(headers)
feature_cols = [h for h in headers if h not in EXCLUDE_COLS and h not in {LABEL_COL, TYPE_COL}]
print(f"\n使用特征列数: {len(feature_cols)} / {len(headers)}")
print(f"特征列: {feature_cols}")

# 区分数值列和类别列
num_cols = [c for c in feature_cols if c not in CAT_COLS]
cat_cols = [c for c in feature_cols if c in CAT_COLS]
print(f"数值列 ({len(num_cols)}): {num_cols}")
print(f"类别列 ({len(cat_cols)}): {cat_cols}")

# ============ 类别编码映射 ============
cat_encoders = {}
for col in cat_cols:
    values = sorted(set(row[col] for row in rows))
    cat_encoders[col] = {v: i for i, v in enumerate(values)}
    print(f"  {col}: {len(values)} unique values")

# type 标签编码
type_values = sorted(set(row[TYPE_COL] for row in rows))
type_encoder = {v: i for i, v in enumerate(type_values)}
print(f"\ntype 类别映射: {type_encoder}")

# ============ 构建特征矩阵 ============
print("\n=== 构建特征矩阵 ===")

# 数值列标准化：记录 min/max
num_min = {}
num_max = {}
for col in num_cols:
    vals = []
    for row in rows:
        v = row[col]
        if v not in ('', None, 'nan'):
            try:
                vals.append(float(v))
            except:
                pass
    if vals:
        num_min[col] = min(vals)
        num_max[col] = max(vals) - min(vals) + 1e-8
    else:
        num_min[col] = 0
        num_max[col] = 1

print(f"数值列范围已统计: {len(num_cols)} 列")

# 转换每行
X_list = []
y_type_list = []
y_label_list = []

for row in rows:
    feat = []
    # 数值特征：标准化
    for col in num_cols:
        v = row[col]
        try:
            v = float(v)
            feat.append((v - num_min[col]) / num_max[col])
        except:
            feat.append(0.0)
    # 类别特征：LabelEncoding
    for col in cat_cols:
        v = row[col]
        feat.append(float(cat_encoders[col].get(v, 0)))
    X_list.append(feat)
    y_type_list.append(type_encoder[row[TYPE_COL]])
    y_label_list.append(int(row[LABEL_COL]))

X = np.array(X_list, dtype=np.float32)
y_type = np.array(y_type_list, dtype=np.int64)
y_label = np.array(y_label_list, dtype=np.int64)

print(f"X shape: {X.shape}")
print(f"y_type shape: {y_type.shape}")
print(f"y_label shape: {y_label.shape}")

# ============ 划分数据集（Stratified） ============
from sklearn.model_selection import train_test_split

# 先分出 test (15%)
X_train_val, X_test, y_type_train_val, y_type_test, y_label_train_val, y_label_test = train_test_split(
    X, y_type, y_label, test_size=0.15, random_state=42, stratify=y_type
)

# 再分出 val (15% of train_val)
X_train, X_val, y_type_train, y_type_val, y_label_train, y_label_val = train_test_split(
    X_train_val, y_type_train_val, y_label_train_val, test_size=0.176, random_state=42, stratify=y_type_train_val
    # 0.176 ≈ 15% / 85%
)

print(f"\n=== 数据划分 ===")
print(f"Train: {X_train.shape[0]} ({X_train.shape[0]/len(X)*100:.1f}%)")
print(f"Val:   {X_val.shape[0]} ({X_val.shape[0]/len(X)*100:.1f}%)")
print(f"Test:  {X_test.shape[0]} ({X_test.shape[0]/len(X)*100:.1f}%)")

# 验证各自分布
type_encoder_inv = {v: k for k, v in type_encoder.items()}
for split_name, y in [('Train', y_type_train), ('Val', y_type_val), ('Test', y_type_test)]:
    c = Counter(y)
    print(f"\n{split_name} type 分布:")
    for k, v in sorted(c.items(), key=lambda x: x[0]):
        print(f"  {type_encoder_inv[k]}: {v}")

# ============ 保存 ============
import os
os.makedirs(OUTPUT_DIR, exist_ok=True)

np.save(f"{OUTPUT_DIR}/X_train.npy", X_train)
np.save(f"{OUTPUT_DIR}/X_val.npy", X_val)
np.save(f"{OUTPUT_DIR}/X_test.npy", X_test)
np.save(f"{OUTPUT_DIR}/y_type_train.npy", y_type_train)
np.save(f"{OUTPUT_DIR}/y_type_val.npy", y_type_val)
np.save(f"{OUTPUT_DIR}/y_type_test.npy", y_type_test)
np.save(f"{OUTPUT_DIR}/y_label_train.npy", y_label_train)
np.save(f"{OUTPUT_DIR}/y_label_val.npy", y_label_val)
np.save(f"{OUTPUT_DIR}/y_label_test.npy", y_label_test)

# 保存元数据
meta = {
    'feature_cols': feature_cols,
    'num_cols': num_cols,
    'cat_cols': cat_cols,
    'type_encoder': type_encoder,
    'num_min': num_min,
    'num_max': num_max,
    'cat_encoders': cat_encoders,
    'input_dim': len(feature_cols),
    'num_classes': len(type_encoder),
}

import json
with open(f"{OUTPUT_DIR}/meta.json", 'w') as f:
    # numpy values not serializable, convert manually
    meta_save = {k: v for k, v in meta.items() if k not in ('num_min', 'num_max', 'cat_encoders')}
    meta_save['num_min'] = {k: float(v) for k, v in num_min.items()}
    meta_save['num_max'] = {k: float(v) for k, v in num_max.items()}
    json.dump(meta_save, f, indent=2)

print(f"\n=== 预处理完成 ===")
print(f"保存至: {OUTPUT_DIR}/")
print(f"特征维度: {len(feature_cols)}")
print(f"类别数: {len(type_encoder)}")