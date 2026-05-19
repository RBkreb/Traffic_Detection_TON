# Attack Configuration v2
# 正常流量比例: 20%
# 增加 mitm/backdoor/ransomware/xss/password 时间窗口

TARGET="172.30.0.20"
ATTACKER="172.30.0.5"

# 攻击时长 (秒) - 针对弱特征攻击加倍
ATTACK_DURATION_BACKDOOR=60      # 原30
ATTACK_DURATION_DDOS=30
ATTACK_DURATION_DOS=30
ATTACK_DURATION_INJECTION=30
ATTACK_DURATION_MITM=60          # 原30, ARP需更长时间
ATTACK_DURATION_PASSWORD=60      # 原30
ATTACK_DURATION_RANSOMWARE=60    # 原30
ATTACK_DURATION_SCANNING=30
ATTACK_DURATION_XSS=60           # 原30

ATTACK_INTERVAL=5               # 攻击间隔缩短

# 正常流量占比 (20%)
TRAFFIC_RATIO=0.2

# 攻击列表
ATTACKS="backdoor,ddos,dos,injection,mitm,password,ransomware,scanning,xss"
