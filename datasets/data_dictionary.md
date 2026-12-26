# Synthetic Windows event data dictionary

`windows_security_events.jsonl` contains one flattened event object per line. EventData fields retain their native Windows spelling and case. The evaluator reads those native names directly, so the fixture does not silently invent a `GroupName` property or apply an undocumented field transformation. `EventID` is the native Windows system event identifier; `timestamp`, `computer`, `channel`, and `provider` are envelope metadata. Other event-specific keys represent EventData fields unless stated otherwise.

All values are synthetic. Source addresses use RFC 5737 documentation ranges and hostnames end in `.invalid`.

| Native EventData field | Normalized meaning | Events | Example |
|---|---|---|---|
| `SubjectUserName` | `subject_user`, actor that initiated the operation | 4624, 4625, 4720, 4732 | `it.provisioner` |
| `TargetUserName` | `target_user` for logon/account events; **target group name** for 4732 | 4624, 4625, 4720, 4732 | `j.smith`; `Administrators` on 4732 |
| `TargetDomainName` | `target_domain`, domain or computer name of the target group on 4732 | 4732 | `WS-030` |
| `MemberName` | `member_name`, account added to the target group | 4732 | `new.contractor` |
| `IpAddress` | `source_ip` reported by the logon event | 4624, 4625 | `198.51.100.24` |
| `LogonType` | `logon_type`; 3 means network logon | 4624, 4625 | `3` |
| `ScriptBlockText` | PowerShell script block body | 4104 | `Get-Service` |
| `Path` | Script file path when present; may be empty for in-memory blocks | 4104 | `C:\ProgramData\job.ps1` |

For Event 4732 specifically, Windows uses `TargetUserName` and `TargetDomainName` for the security-enabled local group being modified. `MemberName` and `MemberSid` identify the added member. `SubjectUserName` identifies the actor. `GroupName` is not a native 4732 EventData field. In the fixture and rule, `TargetUserName: Administrators` identifies the group, while `MemberName` identifies the added account.

## Event IDs and behavior

| Event ID | Meaning | Normal / suspicious context |
|---:|---|---|
| 4624 | Successful logon | Common; only suspicious in context, such as a prior failure burst or unusual origin |
| 4625 | Failed logon | Common individually; a burst can indicate guessing or stale credentials |
| 4104 | PowerShell script block logging | Available when script block logging is enabled; suspicious strings need analyst context |
| 4720 | User account created | Expected during approved provisioning; unusual actor/time needs review |
| 4732 | Member added to a security-enabled local group | Expected during approved administration; privileged group changes need review |

The fixture contains five failed logons followed by a matching successful network logon, a routine unrelated network logon, suspicious-indicator and ordinary PowerShell blocks, account creation, an Administrators addition, and a non-Administrators group addition. It contains no credentials, malware, weaponized payloads, or real user data.
