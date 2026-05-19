#!/usr/bin/env python3
"""
1D-CNN + BiLSTM 训练脚本
Focal Loss + 卡方特征选择
"""

import torch
import torch.nn as nn
import numpy as np
import json
import os
import time
from sklearn.feature_selection import chi2, SelectKBest
from sklearn.preprocessing import MinMaxScaler
from sklearn.metrics import f1_score, precision_recall_fscore_support, accuracy_score
from torch.utils.data import TensorDataset, DataLoader
import warnings
warnings.filterwarnings('ignore')

# ============ 配置 ============
DATA_DIR = "processed_data"
OUTPUT_DIR = "models"
os.makedirs(OUTPUT_DIR, exist_ok=True)

K_BEST = 20
BATCH_SIZE = 512
MAX_EPOCHS = 50
LR = 1e-3
WEIGHT_DECAY = 1e-4
GAMMA = 2.0
PATIENCE = 10
HIDDEN_DIM = 128

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')


# ============ Focal Loss ============
class FocalLoss(nn.Module):
    def __init__(self, gamma=2.0, alpha=None):
        super().__init__()
        self.gamma = gamma
        self.alpha = alpha

    def forward(self, logits, targets):
        ce = nn.functional.cross_entropy(logits, targets, reduction='none')
        pt = torch.exp(-ce)
        focal = (1 - pt) ** self.gamma * ce
        if self.alpha is not None:
            alpha_t = self.alpha[targets]
            focal = alpha_t * focal
        return focal.mean()


# ============ CNN+BiLSTM Model ============
class CNN_BiLSTM(nn.Module):
    def __init__(self, input_dim=1, seq_len=20, hidden_dim=128, num_classes=10):
        super().__init__()
        self.conv1 = nn.Sequential(
            nn.Conv1d(input_dim, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64), nn.ReLU(), nn.MaxPool1d(2))
        self.conv2 = nn.Sequential(
            nn.Conv1d(64, 128, kernel_size=3, padding=1),
            nn.BatchNorm1d(128), nn.ReLU(), nn.MaxPool1d(2))
        self.conv3 = nn.Sequential(
            nn.Conv1d(128, 64, kernel_size=3, padding=1),
            nn.BatchNorm1d(64), nn.ReLU())
        self.lstm = nn.LSTM(64, hidden_dim, num_layers=2,
                            batch_first=True, bidirectional=True, dropout=0.3)
        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim * 2, 128), nn.ReLU(), nn.Dropout(0.3),
            nn.Linear(128, num_classes))

    def forward(self, x):
        x = x.transpose(1, 2)  # (B,seq,1) -> (B,1,seq)
        x = self.conv1(x)
        x = self.conv2(x)
        x = self.conv3(x)
        x = x.transpose(1, 2)  # -> (B, seq_down, 64)
        lstm_out, _ = self.lstm(x)
        return self.classifier(lstm_out[:, -1, :])


def evaluate_dl(loader, model):
    model.eval()
    all_preds, all_labels = [], []
    with torch.no_grad():
        for x, y in loader:
            x = x.to(device)
            out = model(x)
            preds = out.argmax(dim=1)
            all_preds.append(preds.cpu().numpy())
            all_labels.append(y.numpy())
    return np.concatenate(all_preds), np.concatenate(all_labels)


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

    # ============ 卡方特征选择 ============
    print(f"\n=== 卡方特征选择 (K={K_BEST}) ===")
    scaler = MinMaxScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled   = scaler.transform(X_val)
    X_test_scaled  = scaler.transform(X_test)

    selector = SelectKBest(chi2, k=K_BEST)
    X_train_sel = selector.fit_transform(X_train_scaled, y_train).astype(np.float32)
    X_val_sel   = selector.transform(X_val_scaled).astype(np.float32)
    X_test_sel  = selector.transform(X_test_scaled).astype(np.float32)

    feature_names = np.array(meta['feature_cols'])
    selected = feature_names[selector.get_support()]
    print(f"选中特征 ({K_BEST}): {list(selected)}")

    # ============ DataLoaders ============
    seq_len = K_BEST
    train_ds = TensorDataset(
        torch.from_numpy(X_train_sel).float().unsqueeze(-1),
        torch.from_numpy(y_train).long())
    val_ds = TensorDataset(
        torch.from_numpy(X_val_sel).float().unsqueeze(-1),
        torch.from_numpy(y_val).long())
    test_ds = TensorDataset(
        torch.from_numpy(X_test_sel).float().unsqueeze(-1),
        torch.from_numpy(y_test).long())

    train_loader = DataLoader(train_ds, batch_size=BATCH_SIZE, shuffle=True,
                               num_workers=2, pin_memory=True)
    val_loader   = DataLoader(val_ds, batch_size=BATCH_SIZE, shuffle=False,
                               num_workers=2, pin_memory=True)
    test_loader  = DataLoader(test_ds, batch_size=BATCH_SIZE, shuffle=False,
                               num_workers=2, pin_memory=True)

    # ============ 模型 ============
    class_counts = np.bincount(y_train, minlength=num_classes).astype(np.float32)
    alpha = torch.tensor(len(y_train) / (num_classes * class_counts), dtype=torch.float32).to(device)
    print(f"Alpha weights: {alpha.cpu().numpy()}")

    model = CNN_BiLSTM(input_dim=1, seq_len=seq_len, hidden_dim=HIDDEN_DIM,
                        num_classes=num_classes).to(device)
    criterion = FocalLoss(gamma=GAMMA, alpha=alpha)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=MAX_EPOCHS, eta_min=1e-6)
    print(f"参数: {sum(p.numel() for p in model.parameters()):,}")

    # ============ 训练 ============
    print(f"\n=== CNN+BiLSTM Training ===")
    best_f1 = 0.0
    patience_counter = 0
    best_state = None

    t0 = time.perf_counter()
    for epoch in range(1, MAX_EPOCHS + 1):
        model.train()
        for x, y in train_loader:
            x, y = x.to(device), y.to(device)
            optimizer.zero_grad()
            out = model(x)
            loss = criterion(out, y)
            loss.backward()
            optimizer.step()
        scheduler.step()

        if epoch % 5 == 0 or epoch == MAX_EPOCHS:
            val_preds, val_labels = evaluate_dl(val_loader, model)
            val_f1 = f1_score(val_labels, val_preds, average='macro', zero_division=0)
            print(f"[Epoch {epoch}] Val MacroF1={val_f1:.4f}", end='')
            if val_f1 > best_f1:
                best_f1 = val_f1
                patience_counter = 0
                best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
                print(" *BEST*")
            else:
                patience_counter += 1
                print()

        if patience_counter >= PATIENCE:
            print(f"Early stop @ epoch {epoch}")
            break

    t_train = time.perf_counter() - t0

    # ============ 评估 ============
    model.load_state_dict({k: v.to(device) for k, v in best_state.items()})
    test_preds, test_labels = evaluate_dl(test_loader, model)
    acc = accuracy_score(test_labels, test_preds)
    macro_f1 = f1_score(test_labels, test_preds, average='macro', zero_division=0)
    weighted_f1 = f1_score(test_labels, test_preds, average='weighted', zero_division=0)
    prec, rec, f1, _ = precision_recall_fscore_support(test_labels, test_preds, average=None, zero_division=0)

    print(f"\n=== CNN+BiLSTM Results ===")
    print(f"Train time: {t_train:.1f}s ({t_train/60:.1f}min)")
    print(f"Best epoch val macro_f1: {best_f1:.4f}")
    print(f"Accuracy: {acc:.4f}")
    print(f"Macro F1: {macro_f1:.4f}")
    print(f"Weighted F1: {weighted_f1:.4f}")
    print(f"Per-class:")
    for i in range(num_classes):
        print(f"  {type_inv[i]:12s}: P={prec[i]:.3f} R={rec[i]:.3f} F1={f1[i]:.3f}")

    # ============ 保存 ============
    torch.save(best_state, f"{OUTPUT_DIR}/cnn_bilstm.pt")
    print(f"\nModel saved: {OUTPUT_DIR}/cnn_bilstm.pt")

    results = {
        'model': 'CNN+BiLSTM',
        'train_time_s': t_train,
        'best_val_macro_f1': best_f1,
        'accuracy': acc,
        'macro_f1': macro_f1,
        'weighted_f1': weighted_f1,
        'per_class': {type_inv[i]: {'precision': prec[i], 'recall': rec[i], 'f1': f1[i]} for i in range(num_classes)},
        'config': {
            'k_best': K_BEST,
            'batch_size': BATCH_SIZE,
            'max_epochs': MAX_EPOCHS,
            'lr': LR,
            'hidden_dim': HIDDEN_DIM,
        }
    }
    with open(f"{OUTPUT_DIR}/cnn_bilstm_results.json", 'w') as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == '__main__':
    main()
