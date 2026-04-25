import os
import json
import time
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO

from database import init_db, db, Alert
from snort_parser import tail_json_log
from anomaly_engine import AnomalyDetector

app = Flask(
    __name__,
    template_folder='../frontend/templates',
    static_folder='../frontend/static'
)

# Initialize DB
init_db(app)

# Initialize WebSockets
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Initialize Anomaly Detector
anomaly_engine = AnomalyDetector(check_interval=30, training_window_size=50) # Faster window for demo

# Context config
SNORT_LOG = os.environ.get("SNORT_LOG", "/var/log/snort/alert_json.txt")
SNORT_RULES = os.environ.get("SNORT_RULES", "../rules/local.rules")

state = {
    "snort_running": False,
    "demo_mode": False
}

def on_new_snort_alert(parsed_data):
    """Callback fired when a new line is logged by Snort."""
    with app.app_context():
        alert = Alert(
            timestamp=datetime.utcnow(),
            snort_id=f"{parsed_data['sig_id']}:{parsed_data['sig_rev']}",
            sig_id=parsed_data['sig_id'],
            sig_rev=parsed_data['sig_rev'],
            msg=parsed_data['msg'],
            classification=parsed_data['classification'],
            priority=parsed_data['priority'],
            severity=parsed_data['severity'],
            proto=parsed_data['proto'],
            src_ip=parsed_data['src_ip'],
            src_port=parsed_data['src_port'],
            dst_ip=parsed_data['dst_ip'],
            dst_port=parsed_data['dst_port'],
            pkt_num=parsed_data['pkt_num'],
            pkt_len=parsed_data['pkt_len'],
            is_anomaly=False
        )
        db.session.add(alert)
        db.session.commit()
        
        # Broadcast via WebSocket
        socketio.emit('new_alert', alert.to_dict())

        # Update ML Engine
        if alert.src_ip:
            anomaly_engine.update_stats(alert.src_ip, alert.dst_port, alert.pkt_len, acts_as_alert=True)

# ─────────────────────────────────────────────────────
# Flask Routes
# ─────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/alerts")
def api_alerts():
    limit = min(int(request.args.get("limit", 100)), 1000)
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return jsonify({"alerts": [a.to_dict() for a in alerts]})

@app.route("/api/stats")
def api_stats():
    # Simple aggregated stats for the dashboard
    total_alerts = Alert.query.count()
    anomalies = Alert.query.filter_by(is_anomaly=True).count()
    high_sev = Alert.query.filter_by(severity='HIGH').count()
    crit_sev = Alert.query.filter_by(severity='CRITICAL').count()

    return jsonify({
        "total_alerts": total_alerts,
        "anomalies": anomalies,
        "critical_alerts": crit_sev,
        "high_alerts": high_sev,
        "snort_running": state["snort_running"]
    })

@app.route("/api/rules", methods=["GET"])
def get_rules():
    try:
        with open(SNORT_RULES, 'r') as f:
            content = f.read()
            return jsonify({"content": content})
    except Exception as e:
        return jsonify({"error": str(e)}), 404

@app.route("/api/inject_test", methods=["POST"])
def inject_test():
    """Manual injection endpoint for the attack simulation script."""
    data = request.json
    parsed = {
        "timestamp_raw": datetime.utcnow().isoformat(),
        "sig_id": data.get("sig_id", 1000000),
        "sig_rev": 1,
        "msg": data.get("msg", "Test Alert"),
        "classification": data.get("classification", "test"),
        "priority": data.get("priority", 3),
        "severity": data.get("severity", "MEDIUM"),
        "proto": data.get("proto", "TCP"),
        "src_ip": data.get("src_ip", "10.0.0.99"),
        "src_port": data.get("src_port", 5555),
        "dst_ip": data.get("dst_ip", "192.168.1.1"),
        "dst_port": data.get("dst_port", 80),
        "pkt_num": 1,
        "pkt_len": 64
    }
    on_new_snort_alert(parsed)
    return jsonify({"ok": True})

# ─────────────────────────────────────────────────────
# WebSocket Events
# ─────────────────────────────────────────────────────

@socketio.on('connect')
def handle_connect():
    print("[WebSocket] Client connected")
    # Send recent alerts on connect
    alerts = Alert.query.order_by(Alert.timestamp.desc()).limit(50).all()
    socketio.emit('init_alerts', {"alerts": [a.to_dict() for a in alerts]})

# ─────────────────────────────────────────────────────
# Startup
# ─────────────────────────────────────────────────────

if __name__ == "__main__":
    print("[app] Starting SnortIDS Advanced Dashboard")
    
    # 1. Start Anomaly Engine
    anomaly_engine.set_context(socketio, db, app, Alert)
    anomaly_engine.start()

    # 2. Start Snort Log Tailing Thread
    demo_mode = not os.path.exists("/usr/local/snort3/bin/snort")
    state["demo_mode"] = demo_mode
    if not demo_mode:
        state["snort_running"] = True
        threading.Thread(target=tail_json_log, args=(SNORT_LOG, on_new_snort_alert), daemon=True).start()
    else:
        print("[app] Snort binary not found. Running in integration test mode. Use attack_simulation.py to inject traffic.")
    
    # 3. Run Server
    socketio.run(app, host="0.0.0.0", port=5000, allow_unsafe_werkzeug=True)
