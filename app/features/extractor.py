import time
from collections import defaultdict
from typing import Dict, Any, Tuple
from app.config.settings import WINDOW_SIZE

class FeatureExtractor:
    def __init__(self):
        # Store packet history per source IP: src_ip -> list of (timestamp, length, dst_port, tcp_flags)
        self.history = defaultdict(list)
        
        self.protocol_map = {
            'TCP': 0,
            'UDP': 1,
            'ICMP': 2,
            'OTHER': 3
        }

    def _clean_old_history(self, current_time: float) -> None:
        """Remove packets outside the sliding window."""
        cutoff_time = current_time - WINDOW_SIZE
        for src_ip in list(self.history.keys()):
            self.history[src_ip] = [p for p in self.history[src_ip] if p[0] > cutoff_time]
            if not self.history[src_ip]:
                del self.history[src_ip]

    def extract_features(self, packet_data: Dict[str, Any]) -> Dict[str, Any]:
        """Convert a raw packet mapping into an ML-ready feature vector."""
        current_time = packet_data["timestamp"]
        src_ip = packet_data["src_ip"]
        
        self._clean_old_history(current_time)
        
        # Add current packet to history
        self.history[src_ip].append((
            current_time, 
            packet_data.get("length", 0), 
            packet_data.get("dst_port", 0), 
            packet_data.get("tcp_flags", "")
        ))

        history = self.history[src_ip]
        
        # Calculate window-based features
        packet_rate = len(history)
        total_bytes = sum(p[1] for p in history)
        unique_dst_ports = len(set(p[2] for p in history if p[2] > 0))
        syn_count = sum(1 for p in history if 'S' in p[3])

        protocol_name = packet_data.get("protocol", "OTHER")
        protocol_encoded = self.protocol_map.get(protocol_name, 3)
        
        features = {
            "src_ip": src_ip,                 # Not for ML, but for tracking & DB
            "dst_ip": packet_data["dst_ip"],  # Not for ML
            "src_port": packet_data.get("src_port", 0),
            "dst_port": packet_data.get("dst_port", 0),
            "protocol_name": protocol_name,   # For DB
            "protocol": protocol_encoded,     # ML feature
            "length": packet_data.get("length", 0),
            "packet_rate": packet_rate,
            "unique_dst_ports": unique_dst_ports,
            "syn_count": syn_count,
            "total_bytes": total_bytes
        }
        
        return features
