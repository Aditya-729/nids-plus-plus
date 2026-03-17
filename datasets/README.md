# Datasets

Place your CSV training data here.

## Expected CSV format

The training script (`scripts/train_model.py`) expects a CSV with these columns:

| Column           | Type    | Description                                      |
|------------------|---------|--------------------------------------------------|
| src_port         | int     | Source port number                               |
| dst_port         | int     | Destination port number                          |
| protocol         | int     | Encoded protocol: 0=TCP, 1=UDP, 2=ICMP, 3=OTHER |
| length           | int     | Packet length in bytes                           |
| packet_rate      | int     | Packets from same source in time window          |
| unique_dst_ports | int     | Unique destination ports hit in window           |
| syn_count        | int     | SYN packets from source in window                |
| total_bytes      | int     | Total bytes from source in window                |
| label            | string  | Class: Normal / Port Scan / SYN Flood / DoS / Flood |

## Public datasets you can use

- [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html) — classic NIDS benchmark
- [CICIDS 2017](https://www.unb.ca/cic/datasets/ids-2017.html) — modern attack scenarios
- [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) — mixed traffic

If using a public dataset, adapt the column names to match the schema above.
The training script will auto-generate synthetic data if no CSV is provided.
