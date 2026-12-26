# Architecture and engagement plan

## Objective

Demonstrate the detection engineering workflow from event field selection through rule logic, repeatable testing, ATT&CK mapping, and analyst response guidance. The project runs locally; development validation uses PyYAML, pySigma, sigma-cli, and optional network-backed SigmaHQ convention validators.

## Components

| Path | Responsibility |
|---|---|
| `datasets/` | Synthetic JSON Lines Windows event fixtures and field dictionary |
| `02-Detection-Rules/sigma/` | Five detection use cases represented by seven event and correlation rule documents |
| `02-Detection-Rules/rule_documentation/` | Rule-specific intent, triage, and tuning notes |
| `02-Detection-Rules/test_evidence/` | Machine-generated latest run evidence |
| `03-MITRE-Coverage/` | Evidence-backed technique mapping and stated gaps |
| `04-Threat-Hunting/` | Reusable hunt hypothesis and query logic |
| `06-Incident-Cases/` | Synthetic investigation walk-through |
| `07-Response-Playbooks/` | Initial response guidance |
| `08-Rule-Tuning/` | Threshold and false-positive tuning notes |
| `09-Final-Reports/` | Engagement summary |
| `10-Presentation/` | Mentor review outline |
| `tools/` | Validator and fixture evaluator |
| `tests/` | Standard-library unit tests |

## Data flow

`JSONL fixture -> field and rule checks -> event-level detections -> sequence correlation -> positive/negative assertions -> JSON evidence`.
The project evaluator checks the synthetic use cases. Separately, pySigma parses the full rule collection and resolves correlations, and sigma-cli runs the offline core validators. `sigma-cli match` is not used as the fixture oracle in this milestone.

## Planned engagement stages

1. Establish telemetry schema and synthetic baseline (complete).
2. Implement and test initial detections and ATT&CK mapping (complete for this milestone).
3. Add broader endpoint/network telemetry and hunts; compare against representative benign workloads.
4. Validate with a full Sigma toolchain and target SIEM backend; measure precision/recall on an independently labeled corpus.
5. Expand incident cases, response playbooks, and presentation evidence.

## Limitations

The checkout contained no tracked application, tests, or commits at inspection time. A remote fetch was attempted but did not succeed in the network-restricted environment. This implementation is therefore a new local foundation and has not been integrated with upstream project code. Synthetic fixtures do not represent real prevalence, and passing fixture assertions is not a claim of operational effectiveness.
