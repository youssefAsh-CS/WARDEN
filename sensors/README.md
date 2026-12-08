# WARDEN – Network Security Sensors

## Overview

This directory contains the network security monitoring sensor setup developed and tested for the WARDEN project.

The current implementation focuses on offline PCAP analysis using Suricata and Zeek.

## 1. Suricata

- Version tested: 8.0.8
- Docker image: `jasonish/suricata:latest`
- Ruleset: Emerging Threats Open (ET Open)
- Configuration files are stored in `suricata/config/`.

Suricata was successfully tested against a sample PCAP file.

The generated EVE JSON output included DNS events and protocol metadata.

## 2. Zeek

- Version tested: 9.0.2
- Docker image: `zeek/zeek:9.0.2`

Zeek was successfully tested against the same sample PCAP file.

Generated logs included:

- `conn.log` – Network connection records.
- `dns.log` – DNS activity.
- `packet_filter.log` – Packet filter initialization information.

## 3. Current Status

- [x] Suricata Docker image setup
- [x] Suricata configuration validation
- [x] ET Open rules downloaded
- [x] Suricata offline PCAP analysis
- [x] Zeek Docker image setup
- [x] Zeek offline PCAP analysis
- [ ] Wazuh Agent integration
- [ ] Live network traffic monitoring
- [ ] Centralized sensor log forwarding

## 4. Directory Structure

```text
sensors/
├── README.md
├── suricata/
│   └── config/
│       ├── suricata.yaml
│       ├── classification.config
│       ├── reference.config
│       ├── threshold.config
│       └── update.yaml
└── zeek/
```

## 5. Important Notes

PCAP samples, generated logs, and downloaded rule databases are not included in this repository.

The current setup demonstrates offline traffic analysis. Live packet capture and Wazuh integration are planned for later stages.

Configuration paths may need adjustment depending on the deployment environment.