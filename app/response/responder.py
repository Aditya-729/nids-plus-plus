from typing import Dict, Any
from app.response.firewall import FirewallController
from app.response.whitelist import WhitelistManager
from app.utils.logger import app_logger

class AutoResponder:
    def __init__(self):
        self.firewall = FirewallController()
        self.whitelist = WhitelistManager()
        
    def handle_threat(self, threat_data: Dict[str, Any]) -> str:
        """
        Determines and executes the correct response based on threat severity.
        Returns the action taken as a string.
        """
        threat_type = threat_data.get("threat_type", "Normal")
        severity = threat_data.get("severity", "Low")
        src_ip = threat_data.get("source_ip")
        
        if threat_type == "Normal" or not src_ip:
            return "None"
            
        app_logger.warning(f"Threat Detected: {threat_type} from {src_ip} (Severity: {severity})")
        
        if severity == "Low":
            return "Logged"
            
        if severity in ["Medium", "High"]:
            # Check whitelist before blocking
            if self.whitelist.is_safe(src_ip):
                app_logger.warning(f"IP {src_ip} is whitelisted. Bypassing automatic block.")
                return "Logged (Whitelisted)"
                
            # Block the IP
            if severity == "High":
                success = self.firewall.block_ip(src_ip)
                if success:
                    action = "Simulated Block" if self.firewall.dry_run else "Blocked"
                    return action
                else:
                    return "Block Failed"
                    
            # Medium severity logic: maybe flag for review instead of immediate block
            return "Flagged Suspicious"
            
        return "Logged"
