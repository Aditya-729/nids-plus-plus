# NIDS++ — AI-Powered Network Intrusion Detection & Auto-Response System

A local, fully free, end-to-end cybersecurity project that captures live network traffic (or reads PCAP files), classifies threats with machine learning, logs incidents to SQLite, visualises alerts on a Flask dashboard, and can automatically block malicious IPs.

---

## Architecture

```
Network Traffic / PCAP File
        ↓
  PacketSniffer  (app/capture/)
        ↓
 FeatureExtractor (app/features/)
        ↓
  HybridPredictor (app/detection/)
   ├── RuleEngine  — deterministic rules (port scan, SYN flood, DoS)
   └── ML Model    — RandomForestClassifier
        ↓
  AutoResponder  (app/response/)
   ├── Log only
   ├── Flag suspicious
   └── Block IP via firewall (or dry-run simulation)
        ↓
  DatabaseManager (app/database/)  ←→  Flask Dashboard (app/dashboard/)
```

---

## Project Structure

```
nids-plus-plus/
├── app/
│   ├── capture/        packet_sniffer.py
│   ├── features/       extractor.py
│   ├── detection/      model_loader.py, predictor.py, rules.py
│   ├── response/       firewall.py, responder.py, whitelist.py
│   ├── dashboard/      routes.py
│   ├── database/       db.py, schema.py
│   ├── utils/          logger.py, helpers.py
│   └── config/         settings.py
├── datasets/           place CSV training data here
├── models/             trained .pkl files saved here
├── logs/               system.log, error.log
├── scripts/
│   ├── train_model.py
│   ├── simulate_scan.py
│   └── seed_db.py
├── static/             CSS + JS assets
├── templates/          Jinja2 HTML templates
├── tests/              pytest unit tests
├── run.py
└── requirements.txt
```

---

## Setup

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

> On Linux, Scapy requires root for live capture. On Windows, install [Npcap](https://npcap.com/).

### 2. Train the ML model

```bash
python scripts/train_model.py
```

This generates synthetic training data and saves `models/random_forest_nids.pkl`.
To use a real dataset, place a CSV in `datasets/` and update `train_model.py` accordingly (see `datasets/README.md`).

### 3. Initialise the database (optional seed data)

```bash
python scripts/seed_db.py
```

### 4. Start the dashboard

```bash
python run.py --mode dashboard
```

Open `http://localhost:5000` in your browser.

### 5. Start live packet capture (requires admin/root)

```bash
# Linux/Mac
sudo python run.py --mode sniffer

# Windows (run terminal as Administrator)
python run.py --mode sniffer
```

### 6. Analyse a PCAP file instead

Edit `run.py` sniffer section and uncomment:
```python
sniffer.read_pcap(PCAP_PATH)
```
Set `PCAP_PATH` in `app/config/settings.py`.

---

## Simulation / Testing

Generate safe local attack traffic to test detection:

```bash
# Simulate a port scan against localhost
python scripts/simulate_scan.py --type scan --target 127.0.0.1

# Simulate a UDP flood
python scripts/simulate_scan.py --type flood --target 127.0.0.1
```

Run unit tests:

```bash
pytest tests/ -v
```

---

## Configuration

Edit `app/config/settings.py`:

| Setting              | Default         | Description                                  |
|----------------------|-----------------|----------------------------------------------|
| `INTERFACE`          | `None`          | Network interface to sniff (None = default)  |
| `PACKET_COUNT`       | `1000`          | Packets per capture batch                    |
| `WINDOW_SIZE`        | `10`            | Sliding window in seconds for features       |
| `CONFIDENCE_THRESHOLD` | `0.85`        | ML confidence required to trigger High alert |
| `WHITELIST_IPS`      | localhost + GW  | IPs that will never be auto-blocked          |
| `DRY_RUN`            | `True`          | Simulate firewall blocks without OS changes  |

---

## Dashboard Pages

| URL              | Description                              |
|------------------|------------------------------------------|
| `/`              | Live overview with stat cards            |
| `/alerts`        | Full alert history table                 |
| `/blocked`       | Currently blocked IPs with unblock button|
| `/traffic`       | Charts: protocol distribution, threats   |
| `/api/live-stats`| JSON endpoint polled every 5 seconds     |

---

## Auto-Response Logic

| Severity | Action                                      |
|----------|---------------------------------------------|
| Low      | Log only                                    |
| Medium   | Flag as suspicious                          |
| High     | Block IP (real iptables on Linux, dry-run on Windows by default) |

Whitelisted IPs are never blocked. Set `DRY_RUN = False` in settings to enable real firewall rules on Linux.

---

## Detection Logic

The `HybridPredictor` combines two layers:

1. **Rule Engine** — fast, deterministic checks:
   - `unique_dst_ports > 20` in window → Port Scan
   - `syn_count > 50` in window → SYN Flood
   - `packet_rate > 150` in window → DoS / Flood

2. **ML Model** — RandomForestClassifier trained on labelled traffic features. Falls back gracefully if model file is missing.

Rule engine takes priority when it fires; ML fills in the gaps.

---

## Security Cautions

- Test only on your own machine or isolated lab network.
- Do not scan public networks.
- Keep `DRY_RUN = True` until you fully understand the firewall integration.
- `127.0.0.1` and configured gateway IPs are always protected from auto-blocking.

---

## Future Improvements

- PCAP file upload page in dashboard
- Isolation Forest anomaly detection mode
- Feature importance / explainability chart
- WebSocket live updates instead of polling
- Export alerts as CSV
- Docker deployment
- Email / Telegram alerts
