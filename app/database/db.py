import sqlite3
from typing import List, Dict, Any
from datetime import datetime
from app.config.settings import DB_PATH
from app.database.schema import SCHEMA_STATEMENTS
from app.utils.logger import error_logger

class DatabaseManager:
    def __init__(self):
        self.db_path = DB_PATH
        self.init_db()

    def get_connection(self):
        """Get a configured SQLite database connection."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def init_db(self) -> None:
        """Create tables if they don't exist."""
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                for statement in SCHEMA_STATEMENTS:
                    cursor.execute(statement)
                conn.commit()
        except Exception as e:
            error_logger.error(f"Database initialization failed: {e}")

    def insert_alert(self, alert_data: Dict[str, Any]) -> bool:
        """Log a new security alert."""
        query = '''
            INSERT INTO alerts 
            (timestamp, source_ip, destination_ip, source_port, destination_port, 
             protocol, threat_type, confidence, severity, action_taken)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        '''
        
        # Ensure timestamp is ISO format
        ts = alert_data.get("timestamp")
        if isinstance(ts, (int, float)):
            ts = datetime.fromtimestamp(ts).isoformat()
        elif not ts:
            ts = datetime.now().isoformat()
            
        values = (
            ts,
            alert_data.get("source_ip"),
            alert_data.get("destination_ip"),
            alert_data.get("source_port"),
            alert_data.get("destination_port"),
            alert_data.get("protocol"),
            alert_data.get("threat_type"),
            alert_data.get("confidence", 0.0),
            alert_data.get("severity"),
            alert_data.get("action_taken", "None")
        )
        
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                conn.commit()
            return True
        except Exception as e:
            error_logger.error(f"Failed to insert alert: {e}")
            return False

    def insert_blocked_ip(self, ip_address: str, reason: str) -> bool:
        """Record a newly blocked IP."""
        query = '''
            INSERT INTO blocked_ips (ip_address, reason, blocked_at, is_active)
            VALUES (?, ?, ?, 1)
            ON CONFLICT(ip_address) DO UPDATE SET 
                reason=excluded.reason,
                blocked_at=excluded.blocked_at,
                is_active=1
        '''
        values = (ip_address, reason, datetime.now().isoformat())
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                conn.commit()
            return True
        except Exception as e:
            error_logger.error(f"Failed to record blocked IP: {e}")
            return False

    def update_traffic_stats(self, total: int, suspicious: int, normal: int) -> bool:
        """Log periodic traffic counts."""
        query = '''
            INSERT INTO traffic_stats (timestamp, total_packets, suspicious_packets, normal_packets)
            VALUES (?, ?, ?, ?)
        '''
        values = (datetime.now().isoformat(), total, suspicious, normal)
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, values)
                conn.commit()
            return True
        except Exception as e:
            error_logger.error(f"Failed to update traffic stats: {e}")
            return False

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetch latest alerts for dashboard."""
        query = "SELECT * FROM alerts ORDER BY id DESC LIMIT ?"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            error_logger.error(f"Failed to fetch alerts: {e}")
            return []

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """Fetch currently active blocked IPs."""
        query = "SELECT * FROM blocked_ips WHERE is_active = 1 ORDER BY id DESC"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            error_logger.error(f"Failed to fetch blocked IPs: {e}")
            return []
            
    def remove_blocked_ip(self, ip_address: str) -> bool:
        """Mark an IP as unblocked."""
        query = "UPDATE blocked_ips SET is_active = 0 WHERE ip_address = ?"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (ip_address,))
                conn.commit()
            return True
        except Exception as e:
            error_logger.error(f"Failed to fetch blocked IPs: {e}")
            return False

    def get_latest_stats(self) -> Dict[str, Any]:
        """Fetch latest traffic counters."""
        query = "SELECT * FROM traffic_stats ORDER BY id DESC LIMIT 1"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                row = cursor.fetchone()
                return dict(row) if row else {
                    "total_packets": 0, "suspicious_packets": 0, "normal_packets": 0
                }
        except Exception as e:
            error_logger.error(f"Failed to fetch stats: {e}")
            return {"total_packets": 0, "suspicious_packets": 0, "normal_packets": 0}

    def get_protocol_counts(self) -> Dict[str, int]:
        """Count alerts grouped by protocol."""
        query = "SELECT protocol, COUNT(*) as cnt FROM alerts GROUP BY protocol"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                return {row["protocol"]: row["cnt"] for row in cursor.fetchall()}
        except Exception as e:
            error_logger.error(f"Failed to fetch protocol counts: {e}")
            return {}

    def get_threat_counts(self) -> Dict[str, int]:
        """Count alerts grouped by threat type."""
        query = "SELECT threat_type, COUNT(*) as cnt FROM alerts GROUP BY threat_type"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                return {row["threat_type"]: row["cnt"] for row in cursor.fetchall()}
        except Exception as e:
            error_logger.error(f"Failed to fetch threat counts: {e}")
            return {}

    def get_traffic_history(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Fetch recent traffic stat snapshots for charting."""
        query = "SELECT * FROM traffic_stats ORDER BY id DESC LIMIT ?"
        try:
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (limit,))
                rows = [dict(row) for row in cursor.fetchall()]
                return list(reversed(rows))  # chronological order
        except Exception as e:
            error_logger.error(f"Failed to fetch traffic history: {e}")
            return []
