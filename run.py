import argparse
import sys
import os
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

from app.utils.logger import app_logger

def parse_args():
    parser = argparse.ArgumentParser(description="NIDS++: Network Intrusion Detection & Auto-Response")
    parser.add_argument('--mode', type=str, choices=['sniffer', 'dashboard', 'train', 'simulate'], help="Mode to run the application in")
    return parser.parse_args()

def main():
    args = parse_args()

    if not args.mode:
        app_logger.error("No mode provided. Use --help to see available modes.")
        sys.exit(1)

    if args.mode == 'sniffer':
        app_logger.info("Starting Sniffer mode...")
        from app.capture.packet_sniffer import PacketSniffer
        from app.features.extractor import FeatureExtractor
        from app.detection.predictor import HybridPredictor
        from app.response.responder import AutoResponder
        from app.database.db import DatabaseManager
        import threading
        import time

        db = DatabaseManager()
        extractor = FeatureExtractor()
        predictor = HybridPredictor()
        responder = AutoResponder()
        
        # Traffic Counters
        stats = {"total": 0, "suspicious": 0, "normal": 0}
        
        def stat_updater():
            while True:
                time.sleep(10)
                db.update_traffic_stats(stats["total"], stats["suspicious"], stats["normal"])
                
        threading.Thread(target=stat_updater, daemon=True).start()

        def packet_callback(packet_data):
            stats["total"] += 1
            
            # Extract Features
            features = extractor.extract_features(packet_data)
            
            # Predict Threat
            threat_data = predictor.predict(features)
            
            if threat_data["threat_type"] != "Normal":
                stats["suspicious"] += 1
                
                # Auto-Response
                action = responder.handle_threat(threat_data)
                threat_data["action_taken"] = action
                
                # Log Alert
                db.insert_alert(threat_data)
                
                # Log blocked IPs
                if "Block" in action:
                    db.insert_blocked_ip(threat_data["source_ip"], f"{threat_data['threat_type']} detected")
            else:
                stats["normal"] += 1

        sniffer = PacketSniffer(packet_callback)
        
        # To run a PCAP file instead of live capture uncomment the following:
        # from app.config.settings import PCAP_PATH
        # sniffer.read_pcap(PCAP_PATH)
        
        # Run Live Capture
        sniffer.start_live_capture()
        print("Live capture stopped.")

    elif args.mode == 'dashboard':
        app_logger.info("Starting Dashboard...")
        from app.dashboard.routes import app
        app.run(host='0.0.0.0', port=5000)

    elif args.mode == 'train':
        app_logger.info("Starting Model Training...")
        from scripts.train_model import train_model
        train_model()

    elif args.mode == 'simulate':
        app_logger.info("Running simulation...")
        import subprocess
        print("Please run simulations via: python scripts/simulate_scan.py --type <scan|flood> --target 127.0.0.1")

if __name__ == '__main__':
    main()
