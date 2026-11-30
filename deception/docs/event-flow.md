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
    Labels --> Alerts[Attempted access vs confirmed virtual read alerts]
    Alerts --> Select[Select Standard Enhanced or High-risk]
    Select --> Audit[Record recommendation or application evidence]
    Audit --> Commit[Commit event session history alerts and decision]
    Commit --> Publish[Atomic future-session control snapshot]
    Commit --> API[Authenticated dashboard and ECS export]
    Publish --> NewSession[Next Cowrie shell gets private snapshot]
    NewSession --> Verify[Independent SSH file hashes and nonce]
    Verify --> Applied[Only matched proof marks decision applied]
```

Raw logs remain restricted for evidence. Input is always data, never host code.
Replay offsets commit with ingestion; duplicate replay does not increase risk or repeat alerts.
