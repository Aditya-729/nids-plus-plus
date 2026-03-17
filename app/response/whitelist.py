from app.config.settings import WHITELIST_IPS
from app.utils.logger import app_logger

class WhitelistManager:
    def __init__(self):
        self.whitelisted_ips = set(WHITELIST_IPS)
        
    def add_to_whitelist(self, ip: str) -> bool:
        """Add an IP to the whitelist dynamically."""
        if ip not in self.whitelisted_ips:
            self.whitelisted_ips.add(ip)
            app_logger.info(f"IP {ip} added to whitelist.")
            return True
        return False
        
    def remove_from_whitelist(self, ip: str) -> bool:
        """Remove an IP from the whitelist if it is not a hardcoded safe IP."""
        if ip in self.whitelisted_ips and ip not in WHITELIST_IPS:
            self.whitelisted_ips.remove(ip)
            app_logger.info(f"IP {ip} removed from whitelist.")
            return True
        return False

    def is_safe(self, ip: str) -> bool:
        """Check if an IP is strictly prohibited from being blocked."""
        # Also always protect localhost mappings
        if ip.startswith('127.') or ip == '::1':
            return True
        return ip in self.whitelisted_ips
