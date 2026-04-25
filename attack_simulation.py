import time
import requests
import random
import threading


API_URL = "http://127.0.0.1:5000/api/inject_test"

def inject(sig_id, msg, class_type, priority, severity, src, port):
    payload = {
        "sig_id": sig_id,
        "msg": msg,
        "classification": class_type,
        "priority": priority,
        "severity": severity,
        "src_ip": src,
        "src_port": port
    }

    try:
        response = requests.post(API_URL, json=payload)
        print("✅ Sent:", payload)
        print("📡 Status:", response.status_code)
    except Exception as e:
        print("❌ Error sending request:", e)


def flood(ip):
    print(f"[*] Simulating Flood from {ip}")
    for _ in range(50):
        inject(
            100001,
            "ICMP Ping Flood",
            "denial-of-service",
            2,
            "HIGH",
            ip,
            random.randint(1024, 65535)
        )
        time.sleep(0.01)


def port_scan(ip):
    print(f"[*] Simulating Port Scan from {ip}")
    for port in [21, 22, 23, 25, 80, 110, 139, 443, 445, 3389]:
        inject(
            100002,
            "TCP Port Scan Detected",
            "attempted-recon",
            3,
            "MEDIUM",
            ip,
            port
        )
        time.sleep(0.1)


def exploit(ip):
    print(f"[*] Simulating Exploit Attempt from {ip}")
    inject(
        100003,
        "SQL Injection Attempt: UNION SELECT",
        "web-application-attack",
        1,
        "CRITICAL",
        ip,
        5555
    )


if __name__ == "__main__":
    print("=== SOC Attack Simulator ===")
    time.sleep(2)  # allow server to start

    while True:
        # Background traffic
        noise_ip = f"192.168.1.{random.randint(100,200)}"
        inject(
            100004,
            "HTTP GET Request",
            "misc",
            4,
            "INFO",
            noise_ip,
            random.randint(1024, 65535)
        )

        # Random attack
        if random.random() < 0.3:
            attacker = f"10.0.0.{random.randint(2, 50)}"
            choice = random.choice([flood, port_scan, exploit])
            threading.Thread(target=choice, args=(attacker,), daemon=True).start()

        time.sleep(random.uniform(0.5, 2.0))