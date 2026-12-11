# Event processing flow

```mermaid
flowchart TD
    Input[Actual Cowrie JSONL] --> Bound[Bound record and validate types]
    Bound --> Signals[Extract fixed behavior evidence and token IDs]
    Signals --> Redact[Discard credentials arguments messages and arbitrary fields]
    Redact --> Tx[Begin SQLite write transaction]
    Tx --> Duplicate{Event ID exists?}
    Duplicate -->|Yes| Skip[Count duplicate; keep scores unchanged]
    Duplicate -->|No| Session[Update this session counters]
    Session --> Score[Apply unseen capped rule evidence; clamp score]
    Score --> Labels[Persist labels ATTACK IDs and risk history]
    Labels --> Alerts["Attempted access, confirmed read, and credential reuse alerts"]
    Alerts --> Select["Select Standard, Enhanced, or High-risk (with critical fast-track)"]
    Select --> Audit["Record recommendation, live drop, or application evidence"]
    Audit --> Commit["Commit event, session, history, alerts, and decision"]
    Commit --> Publish["Atomic control snapshot (actors, decoy usernames, sources, active sessions)"]
    Commit --> API[Authenticated dashboard and ECS export]
    Publish --> NewSession[Next Cowrie shell gets watermarked persona snapshot]
    Publish --> ActiveSession[Active Cowrie shell drops live decoys in unvisited paths]
    NewSession --> Verify[Independent SSH file hashes and nonce]
    Verify --> Applied[Only matched proof marks decision applied]
```

Raw logs remain restricted for evidence. Input is always data, never host code.
Replay offsets commit with ingestion; duplicate replay does not increase risk or repeat alerts.
