import time
import threading
from collections import defaultdict

try:
    import pandas as pd
    import numpy as np
    from sklearn.ensemble import IsolationForest
    ML_ENABLED = True
except ImportError:
    ML_ENABLED = False

class AnomalyDetector:
    def __init__(self, check_interval=60, training_window_size=100):
        self.check_interval = check_interval
        self.training_window_size = training_window_size
        self.lock = threading.Lock()
        self.running = False
        
        # In-memory tracking per IP. 
        # Format: ip -> { 'pkt_count': 0, 'bytes': 0, 'distinct_ports': set(), 'tcp_flags': defaultdict(int) }
        self.stats = defaultdict(lambda: {
            'pkt_count': 0, 
            'bytes': 0, 
            'distinct_ports': set(),
            'alert_count': 0
        })
        
        if ML_ENABLED:
            self.model = IsolationForest(contamination=0.05, random_state=42)
        else:
            self.model = None
        self.is_trained = False
        self.history = [] # store past feature vectors to retrain
        self.socketio = None
        self.db = None
        self.app = None
        self.AlertModel = None

    def set_context(self, socketio, db, app, AlertModel):
        self.socketio = socketio
        self.db = db
        self.app = app
        self.AlertModel = AlertModel

    def update_stats(self, src_ip, dst_port, pkt_len, acts_as_alert=False):
        with self.lock:
            self.stats[src_ip]['pkt_count'] += 1
            if pkt_len:
                self.stats[src_ip]['bytes'] += pkt_len
            if dst_port:
                self.stats[src_ip]['distinct_ports'].add(dst_port)
            if acts_as_alert:
                self.stats[src_ip]['alert_count'] += 1

    def _extract_features(self):
        features = []
        ips = []
        with self.lock:
            for ip, data in self.stats.items():
                features.append([
                    data['pkt_count'],
                    data['bytes'],
                    len(data['distinct_ports']),
                    data['alert_count']
                ])
                ips.append(ip)
            # Reset stats for next window
            self.stats.clear()
        return ips, features

    def evaluate(self):
        if not ML_ENABLED:
            return

        ips, features = self._extract_features()
        if not features:
            return

        df = pd.DataFrame(features, columns=['pkt_count', 'bytes', 'port_count', 'alert_count'])

        # Store in history for training
        self.history.extend(features)
        
        # Keep history bounded
        if len(self.history) > 1000:
            self.history = self.history[-1000:]

        if len(self.history) >= self.training_window_size:
            # Re-train model periodically
            train_df = pd.DataFrame(self.history, columns=['pkt_count', 'bytes', 'port_count', 'alert_count'])
            self.model.fit(train_df)
            self.is_trained = True

        if self.is_trained:
            predictions = self.model.predict(df)
            scores = self.model.score_samples(df)

            for i, ip in enumerate(ips):
                if predictions[i] == -1: # Anomaly detected
                    reason = self._explain_anomaly(df.iloc[i])
                    score = float(scores[i])
                    self._trigger_anomaly_alert(ip, score, reason)

    def _explain_anomaly(self, row):
        reasons = []
        if row['port_count'] > 20: 
            reasons.append(f"High number of distinct destination ports ({row['port_count']}) implying port scan.")
        if row['pkt_count'] > 1000:
            reasons.append(f"High packet rate ({row['pkt_count']} pkts) implying flood.")
        if row['alert_count'] > 5:
            reasons.append(f"Multiple snort alerts ({row['alert_count']}) correlated with traffic spike.")
        
        if not reasons:
            reasons.append("Multi-dimensional statistical deviation from baseline.")
        return " | ".join(reasons)

    def _trigger_anomaly_alert(self, ip, score, reason):
        print(f"[ANOMALY] IP: {ip} | Score: {score:.2f} | Reason: {reason}")
        
        if not self.app: return
            
        with self.app.app_context():
            from datetime import datetime
            anomaly = self.AlertModel(
                timestamp=datetime.utcnow(),
                snort_id="ANOMALY",
                msg=f"ML Anomaly Detected from {ip}",
                classification="anomaly-detection",
                severity="CRITICAL",
                src_ip=ip,
                is_anomaly=True,
                anomaly_score=score,
                anomaly_reason=reason
            )
            self.db.session.add(anomaly)
            self.db.session.commit()
            
            if self.socketio:
                self.socketio.emit('new_alert', anomaly.to_dict())

    def run(self):
        if not ML_ENABLED:
            print("[ML Engine] ML disabled (sklearn not installed). Bypassing anomaly detection.")
            return

        self.running = True
        print(f"[ML Engine] Started anomaly detection worker. Interval: {self.check_interval}s")
        while self.running:
            time.sleep(self.check_interval)
            try:
                self.evaluate()
            except Exception as e:
                print(f"[ML Engine Error] {e}")

    def start(self):
        thread = threading.Thread(target=self.run, daemon=True)
        thread.start()

    def stop(self):
        self.running = False
