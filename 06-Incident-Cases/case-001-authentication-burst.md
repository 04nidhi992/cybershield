# Case 001 — Synthetic authentication burst

**Status:** exercise only. **Host:** `WS-014.invalid`. **Window:** 2026-01-14 08:00–08:03 UTC.

Five 4625 failures for `j.smith` from `198.51.100.24` were followed by a matching type 3 4624. The sequence meets the lab correlation condition. This alone does not prove compromise.

**Analyst checks:** confirm the address owner and VPN/proxy context; contact the account owner through the approved channel; inspect MFA and session evidence; review process and group changes after authentication; preserve relevant records and timestamps.

**Disposition for fixture:** escalate for investigation; no containment action is implied by synthetic data. Record evidence, confidence, and the reason for any closure.
