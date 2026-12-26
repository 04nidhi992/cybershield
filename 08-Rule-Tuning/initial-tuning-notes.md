# Initial rule tuning notes

- Repeated failures: begin at five within five minutes, grouped by source and target. Compare benign baseline volumes before adjusting; retain a single-event audit trail.
- Failure then success: require ordered events for identical source and target keys. Account for event ingestion delay and clock normalization.
- PowerShell: keywords are triage indicators, not proof of malicious intent. Add script signing, parent process, network destination, and approved automation context where available.
- Account creation and Administrators changes: correlate with approved change tickets and provisioning identities. Avoid broad allowlists that hide activity from a compromised admin account.
- Every exclusion should have an owner, reason, review date, and test case. No tuning has been justified by operational telemetry yet.
