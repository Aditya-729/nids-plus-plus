import os

# Base directory
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))

# Database
DB_PATH = os.path.join(BASE_DIR, 'app', 'database', 'nids.db')

# ML Models
MODEL_DIR = os.path.join(BASE_DIR, 'models')
MODEL_PATH = os.path.join(MODEL_DIR, 'random_forest_nids.pkl')

# Sniffer Settings
PACKET_COUNT = 1000  # Number of packets to sniff per batch in live mode
INTERFACE = None     # Interface to sniff on (None = all/default)
PCAP_PATH = os.path.join(BASE_DIR, 'datasets', 'sample.pcap')

# Feature Extraction Window
WINDOW_SIZE = 10     # Seconds for sliding window aggregation

# ML Thresholds
CONFIDENCE_THRESHOLD = 0.85

# Auto-Response Safety
WHITELIST_IPS = ['127.0.0.1', '192.168.1.1', '8.8.8.8']
DRY_RUN = True  # True = Only simulate blocking, do not touch OS firewall by default

# Logging
LOG_DIR = os.path.join(BASE_DIR, 'logs')
OS_TYPE = os.name # 'nt' for Windows, 'posix' for Linux/Mac
