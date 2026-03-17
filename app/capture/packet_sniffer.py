from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap
from app.utils.logger import app_logger, error_logger
from app.config.settings import PACKET_COUNT, INTERFACE
from typing import Dict, Any, List
import time

class PacketSniffer:
    def __init__(self, callback):
        self.callback = callback
        self.interface = INTERFACE
        self.packet_count = PACKET_COUNT

    def _process_packet(self, packet) -> None:
        """Extract relevant features from a Scapy packet."""
        try:
            if IP in packet:
                # Basic IP info
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                proto = packet[IP].proto
                packet_len = len(packet)
                
                # Default ports
                src_port = 0
                dst_port = 0
                tcp_flags = ""
                
                protocol_name = "OTHER"

                if TCP in packet:
                    protocol_name = "TCP"
                    src_port = packet[TCP].sport
                    dst_port = packet[TCP].dport
                    tcp_flags = str(packet[TCP].flags)
                elif UDP in packet:
                    protocol_name = "UDP"
                    src_port = packet[UDP].sport
                    dst_port = packet[UDP].dport
                elif ICMP in packet:
                    protocol_name = "ICMP"

                packet_data = {
                    "timestamp": time.time(),
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": protocol_name,
                    "length": packet_len,
                    "tcp_flags": tcp_flags
                }
                
                self.callback(packet_data)
        except Exception as e:
            error_logger.error(f"Error processing packet: {e}")

    def start_live_capture(self) -> None:
        """Start sniffing live traffic."""
        app_logger.info(f"Starting live capture on interface {self.interface or 'default'}...")
        try:
            sniff(
                iface=self.interface,
                prn=self._process_packet,
                store=False,
                count=self.packet_count # 0 for infinite, defaults to PACKET_COUNT for batching
            )
        except PermissionError:
            error_logger.error("Permission denied. Needs administrator/root privileges to sniff traffic.")
        except Exception as e:
            error_logger.error(f"Live capture stopped: {e}")

    def read_pcap(self, file_path: str) -> None:
        """Read a PCAP file and process packets."""
        app_logger.info(f"Reading PCAP file: {file_path}")
        try:
            packets = rdpcap(file_path)
            for packet in packets:
                self._process_packet(packet)
            app_logger.info("Finished reading PCAP file.")
        except FileNotFoundError:
            error_logger.error(f"PCAP file not found: {file_path}")
        except Exception as e:
            error_logger.error(f"Error reading PCAP: {e}")
