# LLM triage layer

Alert-driven LLM triage for WARDEN: Wazuh alert -> Alert Gate -> LLM triage -> validator and code rules -> response advisor -> human approval -> audit.

## Files
- `api.py`, `main.py`: FastAPI service, gate, triage, validator, rules, advisor, audit.
- `dashboard.html`: analyst approval page.
- `simulator.py`: sends test alerts to the API.
- `make_scenarios.py`, `scenarios.json`, `scenarios_heldout.json`: synthetic test scenarios (dev seed 7, held-out seed 99).
- `evalcommon.py`, `evaluate.py`: evaluation of rules only, LLM only, LLM + validator, full pipeline.
- `injection_test.py`, `safety_test.py`: prompt-injection and safety tests.

## Setup
Copy `.env.example` to `.env` and fill in `LLM_API_KEY` and `LLM_MODEL`. Never commit `.env`.
`pip install -r requirements.txt`, then `uvicorn api:app`.

## Not included
- `results/`: run outputs.
- `enterprise-attack.json`: MITRE ATT&CK data (55 MB), download it from the MITRE CTI repository and place it next to `main.py`.
