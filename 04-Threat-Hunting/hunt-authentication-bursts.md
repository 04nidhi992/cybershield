# Hunt: authentication bursts followed by access

**Hypothesis:** an account may have been guessed or recovered after repeated failures when one source produces multiple 4625 events and then a successful 4624.

**Scope:** synthetic JSONL in this lab; for a real hunt, use an approved SIEM query over a bounded time range and normalize source, target, event ID, and timestamp.

**Procedure:** group 4625 by source and target in five-minute windows; retain groups with at least five failures; join later 4624 events on both keys within five minutes; inspect endpoint, logon type, account history, and post-logon process telemetry. Exclude no events until their business context is verified.

**Fixture result:** WS-014 has five failures and then a matching success, making it the positive hunt lead. WS-022 has an ordinary success without prior matching failures. This is a hypothesis-led fixture result, not a claim about a real network.
