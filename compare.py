#!/usr/bin/env python3
"""
模型对比编排脚本
运行 MLP、XGBoost、CNN+BiLSTM 三种方法，汇总对比结果

Usage:
    python compare.py               # 运行全部3种方法
    python compare.py --skip mlp    # 跳过 MLP
    python compare.py --skip cnn    # 跳过 CNN+BiLSTM
    python compare.py --skip xgb    # 跳过 XGBoost
"""

import json
import os
import sys
import time
import subprocess

OUTPUT_DIR = "models"
PYTHON = "venv/bin/python"

TASKS = {
    "mlp": {
        "script": "train.py",
        "results_file": "mlp_results.json",
        "label": "MLP+FocalLoss",
    },
    "xgb": {
        "script": "train_xgboost.py",
        "results_file": "xgboost_results.json",
        "label": "XGBoost",
    },
    "cnn": {
        "script": "train_cnn_bilstm.py",
        "results_file": "cnn_bilstm_results.json",
        "label": "CNN+BiLSTM",
    },
}


def run_script(name, script):
    """运行一个训练脚本并返回结果文件路径"""
    print(f"\n{'='*60}")
    print(f"Running: {name}")
    print(f"{'='*60}")
    t0 = time.perf_counter()
    result = subprocess.run([PYTHON, script], capture_output=False)
    t_elapsed = time.perf_counter() - t0
    if result.returncode != 0:
        print(f"ERROR: {name} failed with exit code {result.returncode}")
        return None
    print(f"\n{name} finished in {t_elapsed:.1f}s")
    return os.path.join(OUTPUT_DIR, TASKS[name]["results_file"])


def load_results(results_path):
    """加载 JSON 结果文件"""
    if not os.path.exists(results_path):
        return None
    with open(results_path) as f:
        return json.load(f)


def print_comparison(all_results):
    """打印对比表格"""
    print("\n" + "=" * 70)
    print("模型对比汇总")
    print("=" * 70)

    header = f"{'Model':<20} {'Macro F1':<12} {'Weighted F1':<12} {'Accuracy':<10} {'Time':<10}"
    print(header)
    print("-" * 70)

    sorted_results = sorted(all_results.items(),
                            key=lambda x: x[1].get('macro_f1', 0), reverse=True)

    best = sorted_results[0][1] if sorted_results else None
    for name, r in sorted_results:
        macro = r.get('macro_f1', 0)
        wf1 = r.get('weighted_f1', 0)
        acc = r.get('accuracy', 0)
        t = r.get('train_time_s', 0)
        marker = " **BEST**" if r == best else ""
        print(f"{name:<20} {macro:<12.4f} {wf1:<12.4f} {acc:<10.4f} {t:.0f}s{marker}")
    print("-" * 70)

    # Per-class对比
    if sorted_results and all('per_class' in r for _, r in sorted_results):
        print("\nPer-class F1 对比:")
        classes = list(sorted_results[0][1]['per_class'].keys())
        print(f"{'class':<12} " + " ".join(f"{name:<14}" for name, _ in sorted_results))
        print("-" * (12 + 16 * len(sorted_results)))
        for cls in classes:
            vals = []
            for name, r in sorted_results:
                pc = r['per_class'].get(cls, {})
                f1_val = pc.get('f1', 0)
                vals.append(f"{f1_val:<14.3f}")
            print(f"{cls:<12} " + " ".join(vals))

    print("=" * 70)

    # 保存汇总
    summary = {}
    for name, r in all_results.items():
        summary[name] = {
            'macro_f1': r.get('macro_f1'),
            'weighted_f1': r.get('weighted_f1'),
            'accuracy': r.get('accuracy'),
            'train_time_s': r.get('train_time_s'),
        }
    with open(os.path.join(OUTPUT_DIR, "comparison_summary.json"), 'w') as f:
        json.dump(summary, f, indent=2)
    print(f"Summary saved: {OUTPUT_DIR}/comparison_summary.json")


def main():
    # 解析参数
    skip = set()
    for arg in sys.argv[1:]:
        if arg == '--skip' or arg == '-s':
            continue
        if arg in TASKS:
            skip.add(arg)

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    print("=" * 70)
    print("TON_IoT Model Comparison Runner")
    print("=" * 70)
    print(f"Tasks: {[k for k in TASKS if k not in skip]}")
    if skip:
        print(f"Skipped: {list(skip)}")

    all_results = {}

    for task_name, task_info in TASKS.items():
        if task_name in skip:
            print(f"\n==> Skipping {task_info['label']}")
            continue

        # 尝试加载已有结果
        results_path = os.path.join(OUTPUT_DIR, task_info['results_file'])
        results = load_results(results_path)

        if results is not None:
            print(f"\n==> {task_info['label']} (cached)")
            all_results[task_info['label']] = results
        else:
            print(f"\n==> {task_info['label']}")
            run_script(task_name, task_info['script'])
            results = load_results(results_path)
            if results:
                all_results[task_info['label']] = results

    if all_results:
        print_comparison(all_results)
    else:
        print("No results to compare.")


if __name__ == '__main__':
    main()
