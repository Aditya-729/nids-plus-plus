import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.database.db import DatabaseManager
import time
import random

def seed_database():
    print("Seeding database with sample data...")
    db = DatabaseManager()
    
    # 1. Update Traffic Stats
    print("Adding sample traffic stats...")
    for _ in range(5):
        total = random.randint(1000, 5000)
        suspicious = random.randint(5, 50)
        normal = total - suspicious
        db.update_traffic_stats(total, suspicious, normal)
        time.sleep(0.1)
        
    # 2. Add Sample Alerts
    print("Adding sample alerts...")
    alerts = [
        {
            "timestamp": time.time() - 3600,
            "source_ip": "192.168.1.105",
            "destination_ip": "192.168.1.1",
            "source_port": 54321,
            "destination_port": 22,
            "protocol": "TCP",
            "threat_type": "Brute Force",
            "confidence": 0.88,
            "severity": "High",
            "action_taken": "Blocked"
        },
        {
            "timestamp": time.time() - 1800,
            "source_ip": "10.0.0.45",
            "destination_ip": "192.168.1.10",
            "source_port": 12345,
            "destination_port": 80,
            "protocol": "TCP",
            "threat_type": "Port Scan",
            "confidence": 0.95,
            "severity": "Medium",
            "action_taken": "Logged"
        },
        {
            "timestamp": time.time() - 300,
            "source_ip": "172.16.0.5",
            "destination_ip": "192.168.1.50",
            "source_port": 4444,
            "destination_port": 443,
            "protocol": "UDP",
            "threat_type": "DoS / Flood",
            "confidence": 0.92,
            "severity": "High",
            "action_taken": "Simulated Block"
        }
    ]
    
    for alert in alerts:
        db.insert_alert(alert)
        
    # 3. Add sample blocked IPs
    print("Adding sample blocked IPs...")
    db.insert_blocked_ip("192.168.1.105", "Brute Force attempt on SSH")
    db.insert_blocked_ip("172.16.0.5", "High volume UDP flood detected")
    
    print("Database seeding completed.")

if __name__ == "__main__":
    seed_database()
