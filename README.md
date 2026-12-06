# Scapy DoS Blocker

A lightweight Python packet-rate monitor and automated `iptables` mitigation tool built with Scapy, paired with a local traffic generator for isolated lab testing.

## Overview

This repository demonstrates basic network-layer anomaly detection and automated firewall response:

- `dos_blocker.py`: Sniffs incoming network traffic with Scapy, tracks packet rates per source IP over a sliding time window, and dynamically inserts `iptables` `DROP` rules when an IP exceeds the configured threshold.
- `dos_tester.py`: Sends controlled packet bursts to a target IP in an isolated lab environment to validate detection speed and firewall blocking behavior.

## Requirements

- Linux environment with `iptables` installed
- Python 3
- `scapy` (`pip install scapy` or `sudo apt install python3-scapy`)
- Root (`sudo`) privileges for raw socket packet sniffing and modifying `iptables` rules

## Lab Setup

- Blocker VM: `10.10.10.1/24` on an isolated VirtualBox Internal Network (`intnet`)
- Tester VM: `10.10.10.2/24` on the same VirtualBox `intnet`

Use only in isolated lab environments you own or are authorized to test.

## Usage

### 1. Dry-Run Detection Test

Start the blocker in `--dry-run` mode on the blocker VM (`10.10.10.1`):

    sudo python3 dos_blocker.py --interface eth0 --threshold 15 --window 2 --dry-run

Send test traffic from the tester VM (`10.10.10.2`):

    sudo python3 dos_tester.py --target 10.10.10.1 --iface eth0 --count 150 --duration 5 --syn

### 2. Live Blocking, Cooldown & Cleanup

Run without `--dry-run` to enforce `INPUT` `DROP` rules, with optional cooldown expiration and log file output:

    sudo python3 dos_blocker.py --interface eth0 --threshold 15 --window 2 --cooldown 30 --log-file blocker.log

Check active `iptables` rules and packet counters:

    sudo iptables -L INPUT -n -v --line-numbers

Remove a rule manually when finished:

    sudo iptables -D INPUT -s 10.10.10.2 -j DROP

## CLI Options (`dos_blocker.py`)

- `-i`, `--interface`: Network interface to monitor (required)
- `-t`, `--threshold`: Rate threshold in packets per second (default: `30.0`)
- `-w`, `--window`: Sliding window duration in seconds (default: `2.0`)
- `--cooldown`: Seconds before automatically removing a `DROP` rule (`0` keeps rules until removed manually; default: `0.0`)
- `--proto`: Filter packets by protocol (`all`, `tcp`, `udp`, `icmp`; default: `all`)
- `--dport`: Filter TCP/UDP packets by destination port (e.g., `80`)
- `--allowlist`: Space-separated IPv4 addresses to never block
- `--log-file`: Optional path to append timestamped log entries
- `--dry-run`: Log alerts and planned actions without modifying `iptables`

## Project Structure

- `dos_blocker.py`: Packet-rate monitor and automated iptables blocker
- `dos_tester.py`: Local traffic generator for lab validation
- `README.md`: Project documentation
