# WARDEN - Network Security Sensors

## Docker Compose Setup

The sensors support offline PCAP analysis using Docker Compose.

### Requirements
- Docker Desktop
- Docker Compose v2
- The same local PCAP file placed at `sensors/suricata/pcap/test.pcap` and `sensors/zeek/pcap/test.pcap`.

### Suricata
- Tested version: 8.0.8
- Uses Emerging Threats Open (ET Open) rules.
- The `suricata-rules` service downloads and updates rules before analysis.

Run from the project root:
```bash
docker compose -f sensors/compose.yaml run --rm suricata
```

Update rules separately:
```bash
docker compose -f sensors/compose.yaml run --rm suricata-rules
```

Output: `sensors/suricata/logs/`, including `eve.json`, `fast.log`, `stats.log`, and `suricata.log`.

### Zeek
- Tested version: 9.0.2

Run from the project root:
```bash
docker compose -f sensors/compose.yaml run --rm zeek
```

JSON logs are written to `sensors/zeek/logs-json/`, including `conn.log`, `dns.log`, and `packet_filter.log`.

### Compose Services
- `suricata-rules`: downloads ET Open rules.
- `suricata`: analyzes the PCAP using Suricata.
- `zeek`: analyzes the PCAP using Zeek.

Container images are pinned to specific digests.

## Verified Status
- [x] Suricata offline PCAP analysis and EVE JSON generation.
- [x] ET Open rules download.
- [x] Zeek offline PCAP analysis and JSON log generation.
- [ ] Live network monitoring.
- [ ] Wazuh Agent integration.
- [ ] Centralized sensor log forwarding.
- [ ] End-to-end sensor-to-Wazuh validation.

## Important Notes
- PCAP samples, generated logs, and downloaded rules are excluded from Git.
- This setup currently supports offline PCAP analysis only.
- Successful local analysis does not confirm end-to-end Wazuh integration.
