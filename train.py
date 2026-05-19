#!/usr/bin/env python3
"""
MLP + Focal Loss baseline 训练脚本
无卡方特征选择（使用全部33特征）
"""

import torch
import torch.nn as nn
import numpy as np
import json
import os
import time
from sklearn.metrics import f1_score, precision_recall_fscore_support, accuracy_score
from torch.utils.data import TensorDataset, DataLoader
import warnings
warnings.filterwarnings('ignore')

# ============ 配置 ============
DATA_DIR = "processed_data"
OUTPUT_DIR = "models"
os.makedirs(OUTPUT_DIR, exist_ok=True)

BATCH_SIZE = 2048
MAX_EPOCHS = 80
LR = 5e-4
WEIGHT_DECAY = 1e-4
GAMMA = 2.0
PATIENCE = 15
HIDDEN_DIMS = [256, 128, 64]
DROPOUT = 0.3

device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')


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


class MLP(nn.Module):
    def __init__(self, input_dim=33, num_classes=10, hidden=None, dropout=0.3):
        super().__init__()
        if hidden is None:
            hidden = [256, 128, 64]
        layers = []
        d = input_dim
        for h in hidden:
            layers.extend([
                nn.Linear(d, h), nn.BatchNorm1d(h), nn.ReLU(), nn.Dropout(dropout)])
            d = h
        layers.append(nn.Linear(d, num_classes))
        self.net = nn.Sequential(*layers)

    def forward(self, x):
        return self.net(x)


def evaluate_dl(loader, model):
    model.eval()
    all_preds, all_labels = [], []
    total_loss = 0.0
    with torch.no_grad():
        for x, y in loader:
            x, y = x.to(device), y.to(device)
            out = model(x)
            loss = nn.functional.cross_entropy(out, y)
            total_loss += loss.item() * x.size(0)
            preds = out.argmax(dim=1)
            all_preds.append(preds.cpu().numpy())
            all_labels.append(y.cpu().numpy())
    return np.concatenate(all_preds), np.concatenate(all_labels), total_loss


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
    input_dim = meta['input_dim']
    type_encoder = meta['type_encoder']
    type_inv = {v: k for k, v in type_encoder.items()}
    print(f"数据: train={X_train.shape}, val={X_val.shape}, test={X_test.shape}")
    print(f"输入维度: {input_dim}, 类别数: {num_classes}")

    # ============ DataLoaders ============
    train_ds = TensorDataset(torch.from_numpy(X_train).float(), torch.from_numpy(y_train).long())
    val_ds   = TensorDataset(torch.from_numpy(X_val).float(), torch.from_numpy(y_val).long())
    test_ds  = TensorDataset(torch.from_numpy(X_test).float(), torch.from_numpy(y_test).long())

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

    model = MLP(input_dim=input_dim, num_classes=num_classes, hidden=HIDDEN_DIMS, dropout=DROPOUT).to(device)
    criterion = FocalLoss(gamma=GAMMA, alpha=alpha)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LR, weight_decay=WEIGHT_DECAY)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=MAX_EPOCHS, eta_min=1e-6)
    print(f"参数: {sum(p.numel() for p in model.parameters()):,}")

    # ============ 训练 ============
    print(f"\n=== MLP Training ===")
    print(f"batch_size={BATCH_SIZE}, max_epochs={MAX_EPOCHS}, lr={LR}")
    best_f1 = 0.0
    patience_counter = 0
    best_state = None
    best_epoch = 0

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

        val_preds, val_labels, _ = evaluate_dl(val_loader, model)
        val_f1 = f1_score(val_labels, val_preds, average='macro', zero_division=0)

        if val_f1 > best_f1:
            best_f1 = val_f1
            patience_counter = 0
            best_state = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            best_epoch = epoch

        if epoch % 5 == 0 or epoch == MAX_EPOCHS:
            print(f"[Epoch {epoch}] Val MacroF1={val_f1:.4f}", end='')
            if val_f1 == best_f1:
                print(" *BEST*")
            else:
                print()

        patience_counter += 1
        if patience_counter >= PATIENCE:
            print(f"Early stop @ epoch {epoch}")
            break

    t_train = time.perf_counter() - t0

    # ============ 评估 ============
    model.load_state_dict({k: v.to(device) for k, v in best_state.items()})
    test_preds, test_labels, _ = evaluate_dl(test_loader, model)
    acc = accuracy_score(test_labels, test_preds)
    macro_f1 = f1_score(test_labels, test_preds, average='macro', zero_division=0)
    weighted_f1 = f1_score(test_labels, test_preds, average='weighted', zero_division=0)
    prec, rec, f1, _ = precision_recall_fscore_support(test_labels, test_preds, average=None, zero_division=0)

    print(f"\n=== MLP Results ===")
    print(f"Train time: {t_train:.1f}s ({t_train/60:.1f}min)")
    print(f"Best epoch: {best_epoch}, val macro_f1={best_f1:.4f}")
    print(f"Accuracy: {acc:.4f}")
    print(f"Macro F1: {macro_f1:.4f}")
    print(f"Weighted F1: {weighted_f1:.4f}")
    print(f"Per-class:")
    for i in range(num_classes):
        print(f"  {type_inv[i]:12s}: P={prec[i]:.3f} R={rec[i]:.3f} F1={f1[i]:.3f}")

    # ============ 保存 ============
    torch.save(best_state, f"{OUTPUT_DIR}/mlp_best.pt")
    torch.save(optimizer.state_dict(), f"{OUTPUT_DIR}/mlp_optimizer.pt")
    print(f"\nModel saved: {OUTPUT_DIR}/mlp_best.pt")

    results = {
        'model': 'MLP+FocalLoss',
        'train_time_s': t_train,
        'best_epoch': best_epoch,
        'best_val_macro_f1': best_f1,
        'accuracy': acc,
        'macro_f1': macro_f1,
        'weighted_f1': weighted_f1,
        'per_class': {type_inv[i]: {'precision': prec[i], 'recall': rec[i], 'f1': f1[i]} for i in range(num_classes)},
        'config': {
            'batch_size': BATCH_SIZE,
            'max_epochs': MAX_EPOCHS,
            'lr': LR,
            'hidden_dims': HIDDEN_DIMS,
        }
    }
    with open(f"{OUTPUT_DIR}/mlp_results.json", 'w') as f:
        json.dump(results, f, indent=2)

    return results


if __name__ == '__main__':
    main()
