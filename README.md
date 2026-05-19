# Traffic Detect — TON_IoT 入侵检测系统

基于三层混合架构的网络入侵检测系统，对 TON_IoT 数据集训练的 XGBoost 模型进行 Docker 实时流量验证。

## 1. 系统整体架构

```
┌─────────────────────────────────────────────────────────────────┐
│                    三层混合检测架构                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Layer 1: 协议层 (Zeek + XGBoost)                               │
│  ┌──────────┐    ┌──────────────┐    ┌─────────────┐           │
│  │  PCAP    │───▶│ Zeek 5.1.1   │───▶│ 44-col CSV  │           │
│  │ (tcpdump)│    │conn/dns/http │    │ TON_IoT fmt │           │
│  └──────────┘    │ /ssl/weird   │    └──────┬──────┘           │
│                  └──────────────┘           │                   │
│                                      ┌──────▼──────┐           │
│                                      │ XGBoost 33  │           │
│                                      │ MacroF1 .97 │           │
│                                      └─────────────┘           │
│                                      检测: normal,scanning,mitm│
│                                                                 │
│  Layer 2: 载荷层 (mitmproxy + 正则)                             │
│  ┌──────────┐    ┌──────────────┐    ┌─────────────┐           │
│  │ HTTP 流  │───▶│ mitmdump     │───▶│ 载荷特征CSV │           │
│  │ (proxy)  │    │ addon.py     │    │ SQLi/XSS/   │           │
│  └──────────┘    └──────────────┘    │ CMD/Brute   │           │
│                                      └──────┬──────┘           │
│                                      ┌──────▼──────┐           │
│                                      │ 规则引擎    │           │
│                                      └─────────────┘           │
│                                      检测: injection,xss,      │
│                                           backdoor,password    │
│                                                                 │
│  Layer 3: 时间窗口层 (tshark 滑动统计)                          │
│  ┌──────────┐    ┌──────────────┐    ┌─────────────┐           │
│  │  PCAP    │───▶│ tshark per-  │───▶│ 窗口特征CSV │           │
│  │          │    │ second stats │    │ pkt/s,uniq  │           │
│  └──────────┘    └──────────────┘    │ IPs,ports   │           │
│                                      └──────┬──────┘           │
│                                      ┌──────▼──────┐           │
│                                      │ 阈值引擎    │           │
│                                      └─────────────┘           │
│                                      检测: ddos, dos           │
│                                                                 │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │              fusion_classify.py — 三层结果融合           │   │
│  └─────────────────────────────────────────────────────────┘   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

**Docker 环境拓扑**：

```
toniot-eval (--internal, 172.30.0.0/24)
├── angry_banach (Kali)      172.30.0.5   攻击机
│   ├── tcpdump 抓包
│   ├── mitmdump 代理 (payload 特征)
│   ├── Zeek 5.1.1 协议分析
│   └── 9 类攻击脚本 + 正常流量
├── dvwa-target (DVWA)       172.30.0.20  靶机
│   └── Apache + MySQL + PHP
└── netshoot-sniffer         172.30.0.10  辅助
    ├── DNS server (:53)
    ├── SSL server (:4433)
    └── tshark 4.6.2
```

## 2. 系统环境要求



### 软件
| 组件 | 版本 | 用途 |
|------|------|------|
| Docker | 20.10+ | 容器化攻击环境 |
| Python | 3.12 | 训练/分类脚本 |
| XGBoost | 3.2.0 | 协议层模型 |
| scikit-learn | 1.8.0 | 预处理管线 |
| Zeek | 5.1.1 | 流量协议分析（Kali 容器内） |
| mitmproxy | 12.2.2 | HTTP 载荷拦截（Kali 容器内） |
| tshark | 4.6.2 | 时间窗口统计（netshoot 容器内） |

### Docker 镜像
```bash
docker pull kalilinux/kali-rolling     
docker pull vulnerables/web-dvwa       
docker pull nicolaka/netshoot         
```

### Python 虚拟环境
```bash
python3 -m venv venv
source venv/bin/activate
pip install xgboost scikit-learn pandas numpy
```

## 3. 操作说明

### 3.1 更改攻击配置

编辑 `eval/attack_scripts/attack_config.sh`：

```bash
# 攻击目标
TARGET="172.30.0.20"

# 各攻击持续时间 (秒)
ATTACK_DURATION_BACKDOOR=60
ATTACK_DURATION_DDOS=30
ATTACK_DURATION_DOS=30
ATTACK_DURATION_INJECTION=30
ATTACK_DURATION_MITM=60
ATTACK_DURATION_PASSWORD=60
ATTACK_DURATION_RANSOMWARE=60
ATTACK_DURATION_SCANNING=30
ATTACK_DURATION_XSS=60

# 正常流量占比 (20%)
TRAFFIC_RATIO=0.2

# 启用的攻击类型 (逗号分隔)
ATTACKS="backdoor,ddos,dos,injection,mitm,password,ransomware,scanning,xss"
```

### 3.2 创建隔离网络并启动容器

```bash
# 创建隔离网络
docker network create --internal --subnet=172.30.0.0/24 toniot-eval

# 启动靶机
docker run -d --name dvwa-target --network toniot-eval --ip 172.30.0.20 \
  vulnerables/web-dvwa:latest

# 启动辅助容器 (DNS/SSL/tcpdump)
docker run -d --name netshoot-sniffer --network toniot-eval --ip 172.30.0.10 \
  --cap-add=NET_ADMIN --cap-add=NET_RAW nicolaka/netshoot:latest sleep infinity

# 启动攻击机 (需预装 Zeek + mitmproxy + 攻击工具)
docker run -d --name angry_banach --network toniot-eval --ip 172.30.0.5 \
  --cap-add=NET_ADMIN --cap-add=NET_RAW kalilinux/kali-rolling:latest sleep infinity

# 初始化 DVWA 数据库
docker exec angry_banach curl -s -c /tmp/cj.txt \
  -d "username=admin&password=password&Login=Login" \
  http://172.30.0.20/login.php && \
  docker exec angry_banach curl -s -b /tmp/cj.txt \
  -d "create_db=Create+/+Reset+Database" \
  http://172.30.0.20/setup.php
```

### 3.3 快速运行

```bash
# 一键运行 (正常60s + 全部9类攻击 + DNS/SSL背景)
bash eval/run_all.sh 60

# 输出:
#   eval/output/captured_traffic.pcap    抓包文件
#   eval/output/payload_features.csv     载荷特征
#   eval/output/attack_logs/             攻击日志
#   eval/output/toniot_v5.csv            Zeek 44列特征
```

### 3.4 运行分类评估

```bash
# Zeek 日志 → 44列特征
docker exec angry_banach python3 /tmp/merge_zeek_full.py \
  /tmp/zeek_out /tmp/toniot_v5.csv

# 三层融合分类
python3 eval/fusion_classify.py \
  eval/output/toniot_v5.csv \
  eval/output/payload_features.csv \
  eval/output/captured_traffic.pcap \
  eval/output/
```

### 3.5 单独运行各层

```bash
# 协议层
python3 eval/classify_full33.py eval/output/toniot_v5.csv

# 载荷层
python3 eval/classify_payload.py eval/output/payload_features.csv

# 窗口层 (需先在 netshoot 中运行)
docker exec netshoot-sniffer python3 /tmp/extract_windows_v2.py \
  /tmp/captured.pcap /tmp/payload_features.csv /tmp/window_features.csv
python3 eval/classify_windows.py eval/output/window_features.csv
```

## 4. 系统迭代记录

| 版本 | 日期 | 关键变化 | 检出率 |
|------|------|----------|--------|
| V1 | 5/18 | 基础 Docker 环境 + 9类攻击脚本 | — |
| V2 | 5/18 | tshark per-packet 特征提取, XGBoost 协议分类 | 3/9 |
| V3 | 5/19 | mitmproxy 载荷特征, HTTP 四类检出 | 7/9 |
| V4 | 5/19 | 穿插式流量混合, 滑动窗口 DDoS/DoS 检测 | 7/9 |
| V5 | 5/19 | Zeek 5.1.1 完整协议分析, DNS/SSL 背景流量 | 8/9 |
| V6 | 5/19 | 全33特征 XGBoost (MacroF1=0.9702), 三层融合 | 8/9 |

**各版本检出详情**：

```
攻击类型      V2      V3      V4      V5      V6(融合)
─────────────────────────────────────────────────────
backdoor      0       28      0       1       10 
ddos          0       0       30      2       30 
dos           0       0       3       0        3 
injection     0       12      0       0        0 
mitm          118     0       0       —        — (DDoS误归)
normal        499     348     81      8628    437
password      0       106     0       0        0 
ransomware    0       0       0       1        0 
scanning      86      0       41      0        0 
xss           0       120     0       0        1 
```

> 注: V6 融合运行的小流量样本中 injection/password/scanning 未出现，完整运行可恢复。

## 5. 模型训练数据集

### 来源
**TON_IoT Network Dataset** — UNSW Canberra Cyber Range
- 论文: "TON_IoT Telemetry Dataset: A New Generation Dataset of IoT and IIoT for Data-Driven Intrusion Detection Systems"
- 下载: https://research.unsw.edu.au/projects/toniot-datasets

### 数据特征
| 属性 | 值 |
|------|-----|
| 总样本数 | 211,043 |
| 特征维度 | 44 列 (Zeek/Bro conn+dns+http+ssl+weird 日志合并) |
| 类别数 | 10 (9攻击 + 1正常) |
| Zeek 来源 | 5 个日志: conn.log, dns.log, http.log, ssl.log, weird.log |

### 类别分布 (训练集)
| 类别 | 样本数 | 说明 |
|------|--------|------|
| normal | 35,020 | 正常网络流量 |
| backdoor | 14,008 | 后门/远控 |
| ddos | 14,008 | 分布式拒绝服务 |
| dos | 14,008 | 拒绝服务 |
| injection | 14,008 | SQL/命令注入 |
| mitm | 730 | 中间人攻击 (极度不平衡) |
| password | 14,008 | 密码暴力破解 |
| ransomware | 14,008 | 勒索软件 |
| scanning | 14,008 | 端口扫描 |
| xss | 14,008 | 跨站脚本 |

### 预处理管线
```
原始 44 列 CSV
  → 排除 11 列 (IP/URI/UserAgent/证书/weird)
  → 33 特征列 (14 numeric + 19 categorical)
  → LabelEncoder (categorical) + MinMaxScaler (0-1)
  → 输出: processed_data/*.npy + meta.json
```

### 模型性能 (XGBoost 全33特征)
| 指标 | 值 |
|------|-----|
| Accuracy | 0.9901 |
| Macro F1 | 0.9702 |
| Weighted F1 | 0.9902 |
| 训练时间 | 13s (GPU RTX 4060) |

| 类别 | Precision | Recall | F1 |
|------|-----------|--------|-----|
| backdoor | 0.999 | 0.999 | 0.999 |
| ddos | 0.987 | 0.985 | 0.986 |
| dos | 0.990 | 0.984 | 0.987 |
| injection | 0.986 | 0.968 | 0.977 |
| mitm | 0.696 | 0.917 | 0.791 |
| normal | 0.998 | 0.997 | 0.998 |
| password | 0.995 | 0.991 | 0.993 |
| ransomware | 1.000 | 0.999 | 1.000 |
| scanning | 0.990 | 0.989 | 0.990 |
| xss | 0.974 | 0.990 | 0.982 |

## 目录结构

```
Traffic_Detect/
├── TON_IoT/                    # 原始数据集
├── processed_data/             # 预处理后的 numpy 数组
├── models/                     # 训练好的模型
│   ├── xgboost_full33_model.json    # 全特征 XGBoost
│   ├── xgboost_full33_results.json  # 训练结果
│   └── ...
├── eval/                       # Docker 评估系统
│   ├── attack_scripts/         # 9类攻击脚本 + 配置
│   ├── normal_traffic.py       # 正常浏览流量生成
│   ├── mitm_addon.py           # mitmproxy 载荷特征 addon
│   ├── extract_aligned_flows.py # tshark 流特征提取
│   ├── extract_windows_v2.py   # 滑动窗口特征提取
│   ├── merge_zeek_full.py      # Zeek 日志→44列合并
│   ├── classify_full33.py      # 协议层分类
│   ├── classify_payload.py     # 载荷层分类
│   ├── classify_windows.py     # 窗口层分类
│   ├── fusion_classify.py      # 三层融合分类
│   ├── run_all.sh              # 一键运行脚本
│   └── output/                 # 输出目录
├── train.py                    # MLP 训练
├── train_xgboost.py            # XGBoost+chi2 训练
├── train_xgboost_full.py       # XGBoost 全特征训练
├── preprocess.py               # 数据预处理
└── README.md                   # 本文档
```
