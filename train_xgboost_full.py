#!/usr/bin/env python3
"""XGBoost 全33特征训练 (无chi2选择)"""
import numpy as np, json, os, time
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, precision_recall_fscore_support, accuracy_score
import xgboost as xgb
import warnings; warnings.filterwarnings('ignore')

DATA_DIR = "processed_data"; OUTPUT_DIR = "models"
os.makedirs(OUTPUT_DIR, exist_ok=True)

MAX_DEPTH = 8; N_ESTIMATORS = 300; LEARNING_RATE = 0.1
SUBSAMPLE = 0.8; COLSAMPLE_BYTREE = 0.8; MIN_CHILD_WEIGHT = 3

def main():
    X_train = np.load(f"{DATA_DIR}/X_train.npy").astype(np.float32)
    y_train = np.load(f"{DATA_DIR}/y_type_train.npy")
    X_val   = np.load(f"{DATA_DIR}/X_val.npy").astype(np.float32)
    y_val   = np.load(f"{DATA_DIR}/y_type_val.npy")
    X_test  = np.load(f"{DATA_DIR}/X_test.npy").astype(np.float32)
    y_test  = np.load(f"{DATA_DIR}/y_type_test.npy")

    with open(f"{DATA_DIR}/meta.json") as f:
        meta = json.load(f)
    num_classes = meta['num_classes']
    type_inv = {v: k for k, v in meta['type_encoder'].items()}
    print(f"Data: train={X_train.shape}, val={X_val.shape}, test={X_test.shape}")
    print(f"Features: {X_train.shape[1]} (ALL, no chi2 selection)")

    # MinMaxScaler only (no chi2)
    scaler = MinMaxScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_val_s   = scaler.transform(X_val)
    X_test_s  = scaler.transform(X_test)

    # Sample weights
    class_counts = np.bincount(y_train, minlength=num_classes).astype(np.float32)
    sw = np.array([len(y_train)/(num_classes*class_counts[y]) for y in y_train], dtype=np.float32)

    # Train
    model = xgb.XGBClassifier(objective='multi:softmax', num_class=num_classes,
        max_depth=MAX_DEPTH, learning_rate=LEARNING_RATE, n_estimators=N_ESTIMATORS,
        subsample=SUBSAMPLE, colsample_bytree=COLSAMPLE_BYTREE, min_child_weight=MIN_CHILD_WEIGHT,
        random_state=42, tree_method='hist', device='cuda', verbosity=0, eval_metric='mlogloss')
    
    t0 = time.perf_counter()
    model.fit(X_train_s, y_train, sample_weight=sw, eval_set=[(X_val_s, y_val)], verbose=10)
    t = time.perf_counter()-t0

    y_pred = model.predict(X_test_s)
    acc = accuracy_score(y_test, y_pred)
    mf1 = f1_score(y_test, y_pred, average='macro', zero_division=0)
    wf1 = f1_score(y_test, y_pred, average='weighted', zero_division=0)
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, y_pred, average=None, zero_division=0)

    print(f"\n=== XGBoost 全特征 Results ===")
    print(f"Time: {t:.1f}s  Acc: {acc:.4f}  MacroF1: {mf1:.4f}  WeightedF1: {wf1:.4f}")
    for i in range(num_classes):
        print(f"  {type_inv[i]:12s}: P={prec[i]:.3f} R={rec[i]:.3f} F1={f1[i]:.3f}")

    model.save_model(f"{OUTPUT_DIR}/xgboost_full33_model.json")
    
    results = {'model':'XGBoost-33feat','train_time_s':t,'accuracy':acc,'macro_f1':mf1,'weighted_f1':wf1,
        'per_class':{type_inv[i]:{'precision':prec[i],'recall':rec[i],'f1':f1[i]} for i in range(num_classes)}}
    with open(f"{OUTPUT_DIR}/xgboost_full33_results.json",'w') as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved: {OUTPUT_DIR}/xgboost_full33_model.json")

if __name__ == '__main__':
    main()
