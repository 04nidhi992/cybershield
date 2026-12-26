# Initial account investigation playbook

1. Record the alert ID, host, actor, target, source, timestamps, and event IDs.
2. Preserve the relevant authentication and endpoint telemetry according to the organization’s retention process.
3. Validate whether the source, account, and activity match an approved change or expected user behavior.
4. Correlate authentication with MFA, VPN, process creation, PowerShell, and group changes when available.
5. Escalate to the authorized incident handler if unauthorized access is plausible. Only authorized responders should disable accounts, revoke sessions, or isolate endpoints.
6. Document evidence, uncertainty, disposition, and follow-up tuning needs.
