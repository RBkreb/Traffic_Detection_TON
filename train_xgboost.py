#!/usr/bin/env python3
"""
XGBoost 训练脚本
卡方特征选择 + 样本权重处理类别不平衡
"""

import numpy as np
import json
import os
import time
from sklearn.feature_selection import chi2, SelectKBest
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, precision_recall_fscore_support, accuracy_score
import xgboost as xgb
import warnings
warnings.filterwarnings('ignore')

# ============ 配置 ============
DATA_DIR = "processed_data"
OUTPUT_DIR = "models"
os.makedirs(OUTPUT_DIR, exist_ok=True)

K_BEST = 20          # 卡方选择特征数
MAX_DEPTH = 8
N_ESTIMATORS = 300
LEARNING_RATE = 0.1
SUBSAMPLE = 0.8
COLSAMPLE_BYTREE = 0.8
MIN_CHILD_WEIGHT = 3


def main():
    # ============ 加载数据 ============
    print("=== 加载数据 ===")
    X_train = np.load(f"{DATA_DIR}/X_train.npy").astype(np.float32)
    y_train = np.load(f"{DATA_DIR}/y_type_train.npy")
    X_val   = np.load(f"{DATA_DIR}/X_val.npy").astype(np.float32)
    y_val   = np.load(f"{DATA_DIR}/y_type_val.npy")
    X_test  = np.load(f"{DATA_DIR}/X_test.npy").astype(np.float32)
    y_test  = np.load(f"{DATA_DIR}/y_type_test.npy")

    with open(f"{DATA_DIR}/meta.json") as f:
        meta = json.load(f)

    num_classes = meta['num_classes']
    type_encoder = meta['type_encoder']
    type_inv = {v: k for k, v in type_encoder.items()}
    print(f"数据: train={X_train.shape}, val={X_val.shape}, test={X_test.shape}")
    print(f"类别数: {num_classes}")

    # ============ 卡方特征选择 ============
    print(f"\n=== 卡方特征选择 (K={K_BEST}) ===")
    scaler = MinMaxScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled   = scaler.transform(X_val)
    X_test_scaled  = scaler.transform(X_test)

    selector = SelectKBest(chi2, k=K_BEST)
    X_train_sel = selector.fit_transform(X_train_scaled, y_train)
    X_val_sel   = selector.transform(X_val_scaled)
    X_test_sel  = selector.transform(X_test_scaled)

    feature_names = np.array(meta['feature_cols'])
    selected = feature_names[selector.get_support()]
    print(f"选中特征 ({K_BEST}): {list(selected)}")

    # ============ 样本权重 ============
    class_counts = np.bincount(y_train, minlength=num_classes).astype(np.float32)
    sample_weights = np.array([len(y_train) / (num_classes * class_counts[y]) for y in y_train], dtype=np.float32)
    print(f"类别权重: {dict(zip(range(num_classes), np.round(len(y_train)/(num_classes*class_counts), 2)))}")

    # ============ 训练 ============
    print(f"\n=== XGBoost Training ===")
    print(f"params: max_depth={MAX_DEPTH}, n_estimators={N_ESTIMATORS}, lr={LEARNING_RATE}")

    model = xgb.XGBClassifier(
        objective='multi:softmax',
        num_class=num_classes,
        max_depth=MAX_DEPTH,
        learning_rate=LEARNING_RATE,
        n_estimators=N_ESTIMATORS,
        subsample=SUBSAMPLE,
        colsample_bytree=COLSAMPLE_BYTREE,
        min_child_weight=MIN_CHILD_WEIGHT,
        random_state=42,
        tree_method='hist',
        device='cuda',
        verbosity=0,
        eval_metric='mlogloss',
    )

    t0 = time.perf_counter()
    model.fit(
        X_train_sel, y_train,
        sample_weight=sample_weights,
        eval_set=[(X_val_sel, y_val)],
        verbose=10,
    )
    t_train = time.perf_counter() - t0

    # ============ 评估 ============
    y_pred = model.predict(X_test_sel)
    acc = accuracy_score(y_test, y_pred)
    macro_f1 = f1_score(y_test, y_pred, average='macro', zero_division=0)
    weighted_f1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, average=None, zero_division=0)

    print(f"\n=== XGBoost Results ===")
    print(f"Train time: {t_train:.1f}s ({t_train/60:.1f}min)")
    print(f"Accuracy: {acc:.4f}")
    print(f"Macro F1: {macro_f1:.4f}")
    print(f"Weighted F1: {weighted_f1:.4f}")
    print(f"Per-class:")
    for i in range(num_classes):
        print(f"  {type_inv[i]:12s}: P={prec[i]:.3f} R={rec[i]:.3f} F1={f1[i]:.3f}")

    # ============ 保存 ============
    model.save_model(f"{OUTPUT_DIR}/xgboost_model.json")
    print(f"\nModel saved: {OUTPUT_DIR}/xgboost_model.json")

    # 保存结果
    results = {
        'model': 'XGBoost',
        'train_time_s': t_train,
        'accuracy': acc,
        'macro_f1': macro_f1,
        'weighted_f1': weighted_f1,
        'per_class': {type_inv[i]: {'precision': prec[i], 'recall': rec[i], 'f1': f1[i]} for i in range(num_classes)},
        'config': {
            'k_best': K_BEST,
            'max_depth': MAX_DEPTH,
            'n_estimators': N_ESTIMATORS,
            'learning_rate': LEARNING_RATE,
        }
    }
    with open(f"{OUTPUT_DIR}/xgboost_results.json", 'w') as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == '__main__':
    main()
