# Scapy DoS Blocker

A lightweight Python packet-rate monitor and automated `iptables` mitigation tool built with Scapy, paired with a local traffic generator for isolated lab testing.

## Overview

This repository demonstrates basic network-layer anomaly detection and automated firewall response:

- **`dos_blocker.py`**: Sniffs incoming network traffic with Scapy, tracks packet rates per source IP over a short time window, and dynamically inserts an `iptables` `DROP` rule when an IP exceeds the configured threshold.
- **`dos_tester.py`**: Sends controlled packet bursts to a target IP in an isolated lab environment to validate detection speed and firewall blocking behavior.

## Requirements

- Linux environment with `iptables` installed
- Python 3
- `scapy` (`pip install scapy` or `sudo apt install python3-scapy`)
- Root (`sudo`) privileges for raw socket packet sniffing and modifying `iptables` rules

## Project Structure

```text
scapy-dos-blocker/
├── dos_blocker.py   # Packet-rate monitor and automated iptables blocker
├── dos_tester.py    # Local traffic generator for lab validation
└── README.md        # Project documentation