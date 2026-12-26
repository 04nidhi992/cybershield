# Mentor review outline

1. Objective and scope: local detection engineering lab, no live data.
2. Telemetry: five Windows event types and normalized fields.
3. Rule logic: thresholded authentication, ordered correlation, script indicators, account lifecycle, privileged group change.
4. Validation: required metadata checks and positive/negative synthetic fixture assertions.
5. ATT&CK: T1110, T1059.001, T1136.001, T1098; explain contextual mapping and gaps.
6. Limitations: local Sigma subset, synthetic data, field mapping, absent SIEM and operational efficacy evidence.
7. Next steps: run through an approved Sigma toolchain and SIEM, measure on labeled telemetry, tune with analyst feedback.
