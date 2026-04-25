import json
import time
import os

SEVERITY_MAP = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}

def map_severity(priority):
    if not isinstance(priority, int):
        try:
            priority = int(priority)
        except:
            priority = 4
    return SEVERITY_MAP.get(priority, "INFO")

def parse_snort_json(line):
    try:
        data = json.loads(line.strip())
        
        # Depending on Snort 3 config, src_ap might contain ip:port or be split.
        src_ip = data.get("src_addr", data.get("src_ap", "").split(":")[0] if ":" in data.get("src_ap", "") else data.get("src_ap"))
        src_port = data.get("src_port")
        if not src_port and "src_ap" in data and ":" in data["src_ap"]:
            src_port = int(data["src_ap"].split(":")[1])
            
        dst_ip = data.get("dst_addr", data.get("dst_ap", "").split(":")[0] if ":" in data.get("dst_ap", "") else data.get("dst_ap"))
        dst_port = data.get("dst_port")
        if not dst_port and "dst_ap" in data and ":" in data["dst_ap"]:
            dst_port = int(data["dst_ap"].split(":")[1])

        priority = data.get("priority", 4)

        return {
            "timestamp_raw": data.get("timestamp"),
            "sig_id": data.get("sig_id", data.get("sid")),
            "sig_rev": data.get("sig_rev", data.get("rev")),
            "msg": data.get("msg", "Unknown Alert"),
            "classification": data.get("class", "misc"),
            "priority": priority,
            "severity": map_severity(priority),
            "proto": data.get("proto", "UNKNOWN"),
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "pkt_num": data.get("pkt_num"),
            "pkt_len": data.get("pkt_len")
        }
    except Exception as e:
        # Not a valid JSON line or incomplete
        return None

def tail_json_log(filepath, callback):
    """
    Tails a JSON log file. Calls `callback(parsed_dict)`.
    Continuously retries if the file is recreated or rotated.
    """
    print(f"[Parser] Tailing {filepath}")
    while True:
        try:
            if not os.path.exists(filepath):
                time.sleep(2)
                continue
                
            with open(filepath, 'r') as f:
                # Go to the end of the file unless you want to ingest historical on start
                f.seek(0, 2)
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.1)
                        continue
                    
                    parsed = parse_snort_json(line)
                    if parsed:
                        callback(parsed)
        except Exception as e:
            print(f"[Parser Error] {e}")
            time.sleep(3)
