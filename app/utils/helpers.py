import socket
import struct

def is_valid_ipv4(ip: str) -> bool:
    """Check if string is a valid IPv4 address."""
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return True
    except socket.error:
        return False

def get_protocol_name(proto_num: int) -> str:
    """Convert protocol number to name."""
    mapping = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
    return mapping.get(proto_num, f'OTHER({proto_num})')
