#!/usr/bin/env python3
"""Python-based port scanner — nmap fallback for seccomp-restricted containers"""
import socket
import sys
from datetime import datetime

TARGET = "172.30.0.20"
SUBNET_HOSTS = ["172.30.0.1", "172.30.0.5", "172.30.0.10", "172.30.0.20"]
COMMON_PORTS = [22, 80, 443, 3306, 8080, 8443]

def log(msg):
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)

# Stage 1: Host discovery via connect
log("Stage 1: Host discovery (TCP connect)")
for host in SUBNET_HOSTS:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        result = s.connect_ex((host, 80))
        s.close()
        status = "UP" if result == 0 else "DOWN/no-80"
        log(f"  {host}: {status} (port 80 connect: {result})")
    except Exception as e:
        log(f"  {host}: error ({e})")

# Stage 2: Multi-port scan on target
log(f"Stage 2: Port scan on {TARGET}")
for port in COMMON_PORTS + [x for x in range(3300, 3310)]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        result = s.connect_ex((TARGET, port))
        s.close()
        if result == 0:
            # Banner grab
            try:
                s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s2.settimeout(1)
                s2.connect((TARGET, port))
                s2.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s2.recv(256).decode(errors='ignore').split('\r\n')[0]
                s2.close()
            except:
                banner = "(no banner)"
            log(f"  {TARGET}:{port} OPEN — {banner}")
    except Exception as e:
        pass

# Stage 3: HTTP service fingerprinting
log("Stage 3: HTTP service fingerprinting")
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    s.connect((TARGET, 80))
    s.send(b"GET / HTTP/1.1\r\nHost: 172.30.0.20\r\n\r\n")
    resp = s.recv(1024).decode(errors='ignore')
    for line in resp.split('\r\n')[:8]:
        log(f"  HTTP: {line}")
    s.close()
except Exception as e:
    log(f"  HTTP fingerprint: error ({e})")

log("Scan complete")
