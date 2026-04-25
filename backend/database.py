from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()

class Alert(db.Model):
    __tablename__ = 'alerts'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    snort_id = db.Column(db.String(100), index=True) # Could be sid:gid or similar
    sig_id = db.Column(db.Integer)
    sig_rev = db.Column(db.Integer)
    msg = db.Column(db.String(255))
    classification = db.Column(db.String(100))
    priority = db.Column(db.Integer)
    severity = db.Column(db.String(20), index=True) # CRITICAL, HIGH, MEDIUM, LOW, INFO
    
    proto = db.Column(db.String(20), index=True)
    src_ip = db.Column(db.String(50), index=True)
    src_port = db.Column(db.Integer)
    dst_ip = db.Column(db.String(50), index=True)
    dst_port = db.Column(db.Integer)

    pkt_num = db.Column(db.Integer)
    pkt_len = db.Column(db.Integer)

    # Anomaly fields
    is_anomaly = db.Column(db.Boolean, default=False, index=True)
    anomaly_score = db.Column(db.Float, nullable=True)
    anomaly_reason = db.Column(db.Text, nullable=True)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat(),
            'snort_id': self.snort_id,
            'sig_id': self.sig_id,
            'sig_rev': self.sig_rev,
            'msg': self.msg,
            'classification': self.classification,
            'priority': self.priority,
            'severity': self.severity,
            'proto': self.proto,
            'src_ip': self.src_ip,
            'src_port': self.src_port,
            'dst_ip': self.dst_ip,
            'dst_port': self.dst_port,
            'pkt_num': self.pkt_num,
            'pkt_len': self.pkt_len,
            'is_anomaly': self.is_anomaly,
            'anomaly_score': self.anomaly_score,
            'anomaly_reason': self.anomaly_reason
        }

def init_db(app):
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///E:/SB-ids/db/events.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    db.init_app(app)
    with app.app_context():
        db.create_all()
