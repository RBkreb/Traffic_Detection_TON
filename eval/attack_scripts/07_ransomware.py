#!/usr/bin/env python3
# 7. Ransomware Attack Simulation
# Simulates ransomware behavior: creating many encrypted-looking files, TCP connections
import os
import socket
import random
import string
import time
import sys
from datetime import datetime

TARGET = "172.30.0.20"
TARGET_PORT = 80
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 30
LOG_FILE = "/tmp/attack_logs/ransomware.log"

ENCRYPT_DIR = "/tmp/ransomware_files"
os.makedirs(ENCRYPT_DIR, exist_ok=True)

def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
    print(line)

log(f"START ransomware simulation: {DURATION}s")

# Create "encrypted" files (random data simulating encrypted files)
for i in range(20):
    fname = f"{ENCRYPT_DIR}/encrypted_{i}.{''.join(random.choices(string.ascii_lowercase, k=3))}"
    with open(fname, "wb") as f:
        f.write(os.urandom(random.randint(1024, 10240)))
    log(f"Created encrypted file: {fname}")

# Simulate C2 beaconing: periodic connections to target
start_time = time.time()
beacon_count = 0
while time.time() - start_time < DURATION:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect((TARGET, TARGET_PORT))
        # Send "encrypted" C2 beacon data
        beacon_data = os.urandom(random.randint(64, 512))
        s.send(b"POST /c2.php HTTP/1.1\r\nHost: target\r\nContent-Length: %d\r\n\r\n" % len(beacon_data))
        s.send(beacon_data)
        s.close()
        beacon_count += 1
    except Exception:
        pass
    time.sleep(random.uniform(0.5, 2.0))

# Write ransom note
with open(f"{ENCRYPT_DIR}/README_RANSOM.txt", "w") as f:
    f.write("YOUR FILES HAVE BEEN ENCRYPTED\nSEND BITCOIN TO RECOVER\n")

log(f"END ransomware simulation: {beacon_count} C2 beacons sent")

# Cleanup
for f in os.listdir(ENCRYPT_DIR):
    os.remove(f"{ENCRYPT_DIR}/{f}")
os.rmdir(ENCRYPT_DIR)
