import subprocess
from app.utils.logger import app_logger, error_logger
from app.config.settings import DRY_RUN, OS_TYPE

class FirewallController:
    def __init__(self):
        self.dry_run = DRY_RUN
        self.os_type = OS_TYPE
        
    def block_ip(self, ip: str) -> bool:
        """Block an IP using system firewall commands."""
        if self.dry_run:
            app_logger.info(f"[DRY RUN] Simulated blocking IP: {ip}")
            return True
            
        try:
            if self.os_type == 'posix':
                # Use iptables on Linux/Mac
                app_logger.info(f"Adding iptables drop rule for {ip}")
                subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'], check=True)
            elif self.os_type == 'nt':
                # Use netsh on Windows
                app_logger.info(f"Adding Windows Firewall block rule for {ip}")
                rule_name = f"NIDS_Block_{ip}"
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name="{rule_name}"', 'dir=in', 'action=block', f'remoteip={ip}'
                ], check=True)
            return True
        except Exception as e:
            error_logger.error(f"Failed to block IP {ip} through Firewall: {e}")
            return False

    def unblock_ip(self, ip: str) -> bool:
        """Remove a block rule from the system firewall."""
        if self.dry_run:
            app_logger.info(f"[DRY RUN] Simulated unblocking IP: {ip}")
            return True
            
        try:
            if self.os_type == 'posix':
                app_logger.info(f"Removing iptables drop rule for {ip}")
                subprocess.run(['sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'], check=True)
            elif self.os_type == 'nt':
                app_logger.info(f"Removing Windows Firewall block rule for {ip}")
                rule_name = f"NIDS_Block_{ip}"
                subprocess.run([
                    'netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name="{rule_name}"'
                ], check=True)
            return True
        except Exception as e:
            error_logger.error(f"Failed to unblock IP {ip} through Firewall: {e}")
            return False
