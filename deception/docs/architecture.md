# Local laboratory architecture

```mermaid
flowchart LR
    SSH[Local SSH test client] -->|127.0.0.1:2224| Relay[Fixed-target SSH relay]
    Relay -->|Internal network and PROXY header| Cowrie[Official Cowrie container]
    Cowrie --> Raw[Persistent raw JSONL]
    Raw --> Collector[Bounded tailer with checkpoints]
    Collector --> Normalize[Validate, allowlist, pseudonymize]
    Normalize --> Risk[Explainable capped risk and multi-label behavior]
    Risk --> DB[(SQLite events sessions and score history)]
    DB --> Controller[Future-session adaptive controller]
    Controller --> Audit[(Audited profile decisions)]
    Controller --> Control[Atomic read-only runtime snapshot]
    Control --> Adapter[Cowrie per-session virtual filesystem adapter]
    Adapter --> Cowrie
    Cowrie --> Reads[Confirmed virtual honeytoken reads]
    Reads --> Raw
    DB --> API[Local authenticated FastAPI]
    Audit --> API
    API --> Dashboard[Local authenticated live dashboard]
    API --> Export[SIEM-ready ECS JSONL]
    Proof[Independent localhost SSH file-hash verifier] --> API
    Demo[Synthetic replay and honeytoken access] -->|127.0.0.1:8010| API
    API --> Normalize
```

Cowrie boundary: internal-only Docker network without a default route, non-root, dropped
capabilities, read-only root, outbound/process audit guard. A relay using the same pinned
image bridges localhost access to the fixed internal Cowrie SSH target. Both containers
are hardened; the relay cannot choose destinations from client input. Its PROXY header
preserves the source peer Docker observes. Only the relay publishes the localhost SSH port.
Host boundary: API on loopback; local API key; restricted data ACLs.
Events and their checkpoint/session/decision writes commit atomically. Restart/rotation replays deduplicate.
Actuation changes only new session-private virtual files/hostnames. Active sessions never reload
the control snapshot. A profile remains pending until independent SSH hashes verify its contents.
