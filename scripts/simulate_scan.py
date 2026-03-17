import socket
import time
import argparse
import random

def simulate_port_scan(target_ip):
    print(f"[*] Simulating Port Scan against {target_ip}...")
    ports_to_scan = random.sample(range(1, 1024), 50)
    for port in ports_to_scan:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.01)
            sock.connect_ex((target_ip, port))
            sock.close()
            time.sleep(0.01)
        except Exception:
            pass
    print("[+] Port scan simulation complete.")

def simulate_flood(target_ip, port=80, count=500):
    print(f"[*] Simulating UDP Flood against {target_ip}:{port}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = random.randbytes(1024)
    for _ in range(count):
        try:
            sock.sendto(payload, (target_ip, port))
            time.sleep(0.001)
        except Exception:
            pass
    sock.close()
    print("[+] Flood simulation complete.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate simulated attack traffic for testing.")
    parser.add_argument("--target", type=str, default="127.0.0.1", help="Target IP address")
    parser.add_argument("--type", type=str, choices=["scan", "flood"], required=True, help="Type of attack to simulate")
    
    args = parser.parse_args()
    
    if args.type == "scan":
        simulate_port_scan(args.target)
    elif args.type == "flood":
        simulate_flood(args.target)
