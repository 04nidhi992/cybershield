# CyberShield Detection Engineering Engagement

CyberShield is a local, reproducible detection engineering lab. It ships synthetic Windows event records, Sigma rules, PyYAML/pySigma development validation, a fixture evaluator, ATT&CK mappings, and investigation guidance. It does not connect to a live endpoint or claim to be a production SIEM.

## Quick start (Windows 11 / VS Code)

```powershell
cd C:\Users\ASUS\OneDrive\Desktop\cybershield
\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
\.venv\Scripts\python.exe -m unittest discover -s tests -v
\.venv\Scripts\python.exe tools\validate_and_test.py
```

Use Python 3.11+. Calling the venv interpreter directly avoids PowerShell execution-policy issues with `Activate.ps1`. The runner reads `datasets/windows_security_events.jsonl`, parses the seven Sigma documents with PyYAML and pySigma, validates the rule collection and correlations, evaluates the synthetic cases, and writes a fresh report to `02-Detection-Rules/test_evidence/latest-results.json`.

## Engagement scope

The current milestone covers five detections: repeated failed logons, a successful logon after repeated failures, suspicious PowerShell indicators, account creation, and privileged group membership changes. Helper Sigma rules define the underlying authentication events used by the correlations. See [docs/architecture.md](docs/architecture.md), [docs/testing.md](docs/testing.md), and [03-MITRE-Coverage/coverage.csv](03-MITRE-Coverage/coverage.csv).

All records are synthetic and use reserved `.invalid` hostnames and documentation-only addresses. Tune thresholds and field names against the target Windows collection pipeline before production use.
