from typing import Dict, Any, Tuple

class RuleEngine:
    def __init__(self):
        # Threat definitions
        self.PORT_SCAN_THRESHOLD = 20    # Unique ports in window
        self.SYN_FLOOD_THRESHOLD = 50    # SYN packets in window
        self.DOS_THRESHOLD = 150         # Packets per second in window
        
    def evaluate(self, features: Dict[str, Any]) -> Tuple[str, str, float]:
        """
        Evaluate extracted features against static rules.
        Returns: (threat_type, severity, rule_confidence)
        """
        unique_ports = features.get("unique_dst_ports", 0)
        syn_count = features.get("syn_count", 0)
        packet_rate = features.get("packet_rate", 0)
        
        if unique_ports > self.PORT_SCAN_THRESHOLD:
            return "Port Scan", "High", 0.95
            
        if syn_count > self.SYN_FLOOD_THRESHOLD:
            return "SYN Flood", "High", 0.95
            
        if packet_rate > self.DOS_THRESHOLD:
            return "DoS / Flood", "Medium", 0.85
            
        return "Normal", "Low", 1.0
