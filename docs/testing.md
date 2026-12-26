# Validation and test methodology

Install the development validator dependencies and run in the existing virtual environment:

```powershell
\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
\.venv\Scripts\python.exe -m unittest discover -s tests -v
\.venv\Scripts\python.exe tools\validate_and_test.py
```

The unit suite exercises the five-failure threshold, ordered success, source/account grouping, the five-minute window, PowerShell positive and negative examples, account/group detections, and Event 4732 field semantics. The runner parses every Sigma file with PyYAML, loads the complete ruleset with pySigma (including correlation references), checks correlation type/threshold/window/order, runs sigma-cli core validators, and runs `sigma match` over the actual rules and fixture. The match command uses `--ignore-logsource` because the JSONL fixture mixes Security and PowerShell channels; the individual rules still select their Event IDs and fields. It expects twelve matches across seven rule documents, including one ordered success correlation and no correlation on the unrelated success. Evidence is written to `02-Detection-Rules/test_evidence/latest-results.json`.

The CLI is configured with offline pySigma core validators in `tools/sigma-validation.yml`. The additional SigmaHQ convention validators are installed through `requirements-dev.txt`, but those validators fetch ATT&CK and taxonomy data and could not run in the restricted network environment. Their full online validation is therefore outstanding. The 4732 event model uses native Windows EventData names: `TargetUserName` is the group, `TargetDomainName` is the group domain/computer, and `MemberName` is the added member.

Fixture assertions verify this synthetic corpus only. They do not estimate operational precision/recall, alert volume, or false-positive rates. `sigma-cli check`'s complete SigmaHQ profile should be rerun in a network-enabled environment with its taxonomy cache populated.
