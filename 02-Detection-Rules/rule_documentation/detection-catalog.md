# Detection catalog

## CS-WIN-001 - Repeated failed Windows logons

**Logic:** Security Event 4625; correlate at least five events in five minutes, grouped by native `IpAddress` and `TargetUserName`. **Severity:** medium. **ATT&CK:** T1110, Brute Force (Credential Access). **Triage:** inspect source, target, host, logon type, and subsequent 4624 events; check approved scanners and stale service credentials. **False positives:** mistyped credentials and misconfigured services. The fixture has five matching failures from `198.51.100.24`; fewer than five is a negative case.

## CS-WIN-002 - Successful logon after repeated failures

**Logic:** ordered Sigma correlation: five Event 4625 matches followed by Event 4624 with `LogonType: 3`, all within five minutes and grouped by the same native `IpAddress` and `TargetUserName`. The separate CS-WIN-001 event-count correlation also alerts on five failures without requiring a later success. **Severity:** high. **ATT&CK:** T1110. **Triage:** validate source and account, check MFA/VPN context, then review endpoint and privilege activity after the logon. **False positives:** a user may correct a mistyped password during a short service issue. The fixture's WS-014 sequence is positive; WS-022's unpreceded success and mismatched-key cases are negative.

## CS-WIN-003 - Suspicious PowerShell script-block indicators

**Logic:** PowerShell Operational Event 4104; `ScriptBlockText` contains `DownloadString`, `FromBase64String`, or `Invoke-Expression`. **Severity:** high. **ATT&CK:** T1059.001, PowerShell (Execution). **Triage:** reconstruct split script blocks by `ScriptBlockId`, inspect `Path`, and correlate with process and network events. **False positives:** approved admin scripts may retrieve or decode configuration. A decode-indicator block is positive; a basic `Get-Service` block is negative. `-EncodedCommand` belongs in process creation command-line telemetry, not this 4104 rule.

## CS-WIN-004 - New Windows user account

**Logic:** Security Event 4720. **Severity:** medium. **ATT&CK:** T1136, Create Account (Persistence). The event/rule does not distinguish local from domain accounts, so it does not claim T1136.001. **Triage:** verify `SubjectUserName`, `TargetUserName`, host, ticket, and nearby group or logon events. **False positives:** approved onboarding, service account provisioning, and application installation.

## CS-WIN-005 - Member added to local Administrators

**Logic:** Security Event 4732 where native `TargetUserName` equals `Administrators`. In this event, `TargetUserName` is the **group**, `TargetDomainName` is its domain/computer, and `MemberName` identifies the **added account**. **Severity:** high. **ATT&CK:** T1098.007, Additional Local or Domain Groups. **Triage:** verify `SubjectUserName`, `MemberName`, target group/domain, host, approval, and subsequent logons. **False positives:** approved privileged access and endpoint maintenance. The fixture includes an Administrators positive and a Remote Desktop Users negative.

## Native field handling and scope

Rules and fixture retain native Windows EventData names for the fields used in detection. The dictionary documents their normalized meanings. In particular, no native `GroupName` field is assumed for Event 4732. Authentication correlations group on the same native `IpAddress` and `TargetUserName` fields for both 4625 and 4624. Ordinary 4624 network logons are not tagged or reported as independent T1078 detections; valid-account misuse is contextual and is a documented coverage gap.

The PowerShell rule uses only script-block contents. It does not claim to detect `-EncodedCommand` process arguments; that requires process creation telemetry such as Event 4688 and a separate detection.
