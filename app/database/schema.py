# SQLite Table Schemas

CREATE_ALERTS_TABLE = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    source_port INTEGER,
    destination_port INTEGER,
    protocol TEXT,
    threat_type TEXT,
    confidence REAL,
    severity TEXT,
    action_taken TEXT
);
"""

CREATE_BLOCKED_IPS_TABLE = """
CREATE TABLE IF NOT EXISTS blocked_ips (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT UNIQUE,
    reason TEXT,
    blocked_at TEXT,
    is_active INTEGER DEFAULT 1
);
"""

CREATE_TRAFFIC_STATS_TABLE = """
CREATE TABLE IF NOT EXISTS traffic_stats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    total_packets INTEGER,
    suspicious_packets INTEGER,
    normal_packets INTEGER
);
"""

CREATE_SYSTEM_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS system_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    level TEXT,
    message TEXT
);
"""

SCHEMA_STATEMENTS = [
    CREATE_ALERTS_TABLE,
    CREATE_BLOCKED_IPS_TABLE,
    CREATE_TRAFFIC_STATS_TABLE,
    CREATE_SYSTEM_LOGS_TABLE
]
