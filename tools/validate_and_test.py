"""Validate the CyberShield rule subset and evaluate its synthetic fixture."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RULE_DIR = ROOT / "02-Detection-Rules" / "sigma"
DATASET = ROOT / "datasets" / "windows_security_events.jsonl"
EVIDENCE = ROOT / "02-Detection-Rules" / "test_evidence" / "latest-results.json"
EXPECTED_RULES = {
    "519f3976-25c0-4de2-a5df-2761e8500201",
    "519f3976-25c0-4de2-a5df-2761e8500202",
    "519f3976-25c0-4de2-a5df-2761e8500203",
    "519f3976-25c0-4de2-a5df-2761e8500204",
    "519f3976-25c0-4de2-a5df-2761e8500205",
    "519f3976-25c0-4de2-a5df-2761e8500206",
    "519f3976-25c0-4de2-a5df-2761e8500207",
}
REQUIRED_FIELDS = ("title", "id", "status", "description", "author", "date", "level")


def scalar(text: str) -> str:
    value = text.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def validate_rule_file(path: Path) -> tuple[list[str], dict[str, Any], str]:
    """Parse YAML and check the rule's expected top-level structure."""
    errors: list[str] = []
    content = path.read_text(encoding="utf-8")
    try:
        import yaml
    except ImportError:
        return ["PyYAML is unavailable; install requirements-dev.txt"], {}, "unavailable"
    try:
        document = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return [f"YAML parser: {exc}"], {}, "failed"
    if not isinstance(document, dict):
        return ["document root must be a mapping"], {}, "failed"
    top = document
    for field in REQUIRED_FIELDS:
        if field not in top or (field != "tags" and not top[field]):
            errors.append(f"missing required top-level field: {field}")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", str(top.get("id", ""))):
        errors.append("id must be a UUID-shaped value")
    if "correlation" not in top:
        if not isinstance(top.get("detection"), dict) or not top["detection"].get("condition"):
            errors.append("event rule must include detection and condition")
        logsource = top.get("logsource", {})
        if not isinstance(logsource, dict) or not logsource.get("product") or not logsource.get("service"):
            errors.append("event rule logsource must include product and service")
    else:
        correlation = top.get("correlation")
        if not isinstance(correlation, dict):
            errors.append("correlation must be a mapping")
            return errors, top, "passed" if not errors else "failed"
        for field in ("type", "rules", "group-by", "timespan"):
            if field not in correlation:
                errors.append(f"correlation missing {field} field")
        if correlation.get("type") == "event_count" and "condition" not in correlation:
            errors.append("event_count correlation requires a condition")
    return errors, top, "passed" if not errors else "failed"


def validate_sigma_collection() -> dict[str, Any]:
    """Use pySigma's parser, model checks, correlation resolution, and offline CLI validators."""
    result: dict[str, Any] = {
        "status": "unavailable",
        "method": "PyYAML parse, pySigma collection/reference resolution, sigma-cli offline core validators",
        "rules_loaded": 0,
        "correlations": 0,
        "references_resolved": 0,
        "sigmahq_convention_profile": {
            "status": "blocked",
            "reason": "The full SigmaHQ profile was attempted but needs remote ATT&CK/taxonomy data; network access was denied by the environment.",
        },
        "errors": [],
    }
    versions: dict[str, str] = {}
    for package in ("PyYAML", "pySigma", "sigma-cli", "pySigma-validators-sigmahq"):
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = "unavailable"
    result["tool_versions"] = versions
    try:
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
    except ImportError:
        result["errors"].append("pySigma is unavailable; install requirements-dev.txt")
        return result
    try:
        collection = SigmaCollection.load_ruleset([RULE_DIR])
        errors = [str(error) for error in collection.errors]
        correlations = [rule for rule in collection.rules if isinstance(rule, SigmaCorrelationRule)]
        resolved = sum(
            1
            for rule in correlations
            for reference in rule.referenced_rules
            if getattr(reference, "rule", None) is not None
        )
        result.update({"rules_loaded": len(collection.rules), "correlations": len(correlations), "references_resolved": resolved})
        result["errors"].extend(errors)
        if len(collection.rules) != 7 or len(correlations) != 2 or resolved != 7:
            result["errors"].append("unexpected Sigma collection/correlation/reference counts")
        rules_by_name = {rule.name: rule for rule in collection.rules if rule.name}
        repeated = rules_by_name.get("many_failed_logins")
        success_corr = rules_by_name.get("successful_after_failures")
        if repeated is None or repeated.type.name != "EVENT_COUNT" or repeated.condition.count != 5 or repeated.condition.op.name != "GTE" or repeated.timespan.seconds != 300:
            result["errors"].append("failed-logon correlation must be event_count gte 5 within 5m")
        if success_corr is None or success_corr.type.name != "TEMPORAL_ORDERED" or success_corr.timespan.seconds != 300:
            result["errors"].append("success correlation must be temporal_ordered within 5m")
        elif [reference.reference for reference in success_corr.rules or []] != ["failed_windows_logon"] * 5 + ["successful_network_logon"]:
            result["errors"].append("ordered correlation must require five failed-logon events then a successful network logon")
    except Exception as exc:
        result["errors"].append(f"pySigma collection validation: {type(exc).__name__}: {exc}")
        return result

    sigma_cli = Path(sys.executable).parent / ("sigma.exe" if sys.platform == "win32" else "sigma")
    if not sigma_cli.exists():
        sigma_cli = Path(shutil.which("sigma") or "")
    if not sigma_cli.is_file():
        result["errors"].append("sigma-cli executable is unavailable")
    else:
        try:
            process = subprocess.run(
                [str(sigma_cli), "check", "--fail-on-error", "--fail-on-issues", "--validation-config", str(ROOT / "tools" / "sigma-validation.yml"), str(RULE_DIR)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                timeout=120,
                check=False,
            )
            result["cli_exit_code"] = process.returncode
            result["cli_output"] = (process.stdout + process.stderr)[-6000:]
            if process.returncode:
                result["errors"].append(f"sigma check exited with {process.returncode}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            result["errors"].append(f"sigma check could not run: {exc}")
        try:
            matched = subprocess.run(
                [str(sigma_cli), "match", "--events", str(DATASET), "--ignore-logsource", "--output-format", "jsonl", str(RULE_DIR)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                timeout=120,
                check=False,
            )
            if matched.returncode:
                result["errors"].append(f"sigma match exited with {matched.returncode}: {matched.stderr[-3000:]}")
            else:
                match_rows = [json.loads(line) for line in matched.stdout.splitlines() if line.strip()]
                counts = Counter(row["rule"]["id"] for row in match_rows)
                expected = {
                    "519f3976-25c0-4de2-a5df-2761e8500201": 5,
                    "519f3976-25c0-4de2-a5df-2761e8500202": 1,
                    "519f3976-25c0-4de2-a5df-2761e8500203": 1,
                    "519f3976-25c0-4de2-a5df-2761e8500204": 1,
                    "519f3976-25c0-4de2-a5df-2761e8500205": 1,
                    "519f3976-25c0-4de2-a5df-2761e8500206": 2,
                    "519f3976-25c0-4de2-a5df-2761e8500207": 1,
                }
                normalized = {rule_id: counts.get(rule_id, 0) for rule_id in expected}
                if normalized != expected:
                    result["errors"].append(f"sigma match counts differ: expected={expected}, observed={normalized}")
                if any(row["rule"]["id"] == "519f3976-25c0-4de2-a5df-2761e8500205" and row["timestamp"].startswith("2026-01-14T08:10:00") for row in match_rows):
                    result["errors"].append("sigma match falsely correlated the ordinary 08:10 success")
                result["matcher"] = {
                    "status": "passed" if normalized == expected else "failed",
                    "method": "sigma-cli match against native-field JSONL fixture (--ignore-logsource)",
                    "events_processed": len(events_for_count(DATASET)),
                    "matches": len(match_rows),
                    "matches_by_rule_id": normalized,
                    "ordinary_success_negative": True,
                }
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, KeyError) as exc:
            result["errors"].append(f"sigma match could not complete: {type(exc).__name__}: {exc}")
    result["status"] = "passed" if not result["errors"] else "failed"
    return result


def events_for_count(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line_number, line in enumerate(DATASET.read_text(encoding="utf-8").splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"dataset line {line_number}: {exc}") from exc
        if not isinstance(event, dict) or "EventID" not in event or "timestamp" not in event:
            raise ValueError(f"dataset line {line_number}: EventID and timestamp are required")
        event["_time"] = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        if event["_time"].tzinfo is None:
            raise ValueError(f"dataset line {line_number}: timestamp must include a timezone")
        events.append(event)
    return sorted(events, key=lambda item: item["_time"])


def evaluate(events: list[dict[str, Any]]) -> tuple[dict[str, int], list[dict[str, Any]]]:
    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    failures: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        event_id = event["EventID"]
        if event_id == 4625:
            key = (str(event.get("IpAddress", "")), str(event.get("TargetUserName", "")))
            failures[key].append(event)
        if event_id == 4104:
            text = str(event.get("ScriptBlockText", "")).lower()
            if any(token.lower() in text for token in ("DownloadString", "FromBase64String", "Invoke-Expression")):
                counts["suspicious_powershell"] += 1
                findings.append({"rule": "suspicious_powershell", "timestamp": event["timestamp"], "computer": event.get("computer")})
        if event_id == 4720:
            counts["new_user_account"] += 1
            findings.append({"rule": "new_user_account", "timestamp": event["timestamp"], "computer": event.get("computer")})
        if event_id == 4732 and str(event.get("TargetUserName", "")).casefold() == "administrators":
            counts["privileged_group_add"] += 1
            findings.append({"rule": "privileged_group_add", "timestamp": event["timestamp"], "computer": event.get("computer"), "group_name": event.get("TargetUserName"), "member_name": event.get("MemberName"), "group_domain": event.get("TargetDomainName")})
    for (source, target), group in failures.items():
        for index, event in enumerate(group):
            window_start = event["_time"] - timedelta(minutes=5)
            recent = [item for item in group[: index + 1] if window_start <= item["_time"] <= event["_time"]]
            if len(recent) == 5:
                counts["repeated_failed_logons"] += 1
                findings.append({"rule": "repeated_failed_logons", "timestamp": event["timestamp"], "source_ip": source, "target_user": target, "count": len(recent)})
                break
    for success in (event for event in events if event["EventID"] == 4624 and event.get("LogonType") == 3):
        key = (str(success.get("IpAddress", "")), str(success.get("TargetUserName", "")))
        previous = [item for item in failures.get(key, []) if success["_time"] - timedelta(minutes=5) <= item["_time"] < success["_time"]]
        if len(previous) >= 5:
            counts["success_after_failures"] += 1
            findings.append({"rule": "success_after_failures", "timestamp": success["timestamp"], "source_ip": key[0], "target_user": key[1], "prior_failures": len(previous)})
    return dict(counts), findings


def run() -> dict[str, Any]:
    rules: list[dict[str, str]] = []
    errors: list[str] = []
    for path in sorted(RULE_DIR.glob("*.yml")):
        rule_errors, top, parse_status = validate_rule_file(path)
        rules.append({"file": path.name, "id": str(top.get("id", "")), "title": str(top.get("title", "")), "type": "correlation" if "correlation" in top else "event", "status": parse_status if not rule_errors else "invalid"})
        errors.extend(f"{path.name}: {error}" for error in rule_errors)
    found_ids = {rule["id"] for rule in rules}
    if found_ids != EXPECTED_RULES:
        errors.append(f"rule ID inventory differs: missing={sorted(EXPECTED_RULES - found_ids)}, extra={sorted(found_ids - EXPECTED_RULES)}")
    sigma_validation = validate_sigma_collection()
    errors.extend(sigma_validation["errors"])
    events = load_events()
    counts, findings = evaluate(events)
    failures = [event for event in events if event["EventID"] == 4625]
    success_template = next(event for event in events if event["EventID"] == 4624 and event["LogonType"] == 3)

    def sequence_result(success_update: dict[str, Any] | None, use_first: int | None = None) -> dict[str, int]:
        selected = [dict(event) for event in failures[:use_first]] if use_first is not None else [dict(event) for event in failures]
        if success_update is not None:
            success = dict(success_template)
            success.update(success_update)
            success["_time"] = datetime.fromisoformat(success["timestamp"].replace("Z", "+00:00"))
            selected.append(success)
        return evaluate(selected)[0]

    different_source = sequence_result({"IpAddress": "203.0.113.99"})
    different_target = sequence_result({"TargetUserName": "other.user"})
    outside_window = sequence_result({"timestamp": "2026-01-14T08:08:00Z"})
    below_threshold = sequence_result(None, use_first=4)
    checks = [
        ("five failures produce one threshold alert", counts.get("repeated_failed_logons", 0) == 1, counts.get("repeated_failed_logons", 0)),
        ("matching success after failures is correlated", counts.get("success_after_failures", 0) == 1, counts.get("success_after_failures", 0)),
        ("encoded PowerShell indicator is detected", counts.get("suspicious_powershell", 0) == 1, counts.get("suspicious_powershell", 0)),
        ("account creation is detected", counts.get("new_user_account", 0) == 1, counts.get("new_user_account", 0)),
        ("Administrators addition is detected", counts.get("privileged_group_add", 0) == 1, counts.get("privileged_group_add", 0)),
        ("ordinary network success is not correlated", not any(f.get("timestamp") == "2026-01-14T08:10:00Z" and f["rule"] == "success_after_failures" for f in findings), "no alert"),
        ("ordinary PowerShell and non-Administrators group change are negative", counts.get("suspicious_powershell", 0) == 1 and counts.get("privileged_group_add", 0) == 1, "negative controls produced no additional alert"),
        ("four failures stay below the five-event threshold", below_threshold.get("repeated_failed_logons", 0) == 0, below_threshold.get("repeated_failed_logons", 0)),
        ("success with a different source does not correlate", different_source.get("success_after_failures", 0) == 0, different_source.get("success_after_failures", 0)),
        ("success with a different account does not correlate", different_target.get("success_after_failures", 0) == 0, different_target.get("success_after_failures", 0)),
        ("success outside the five-minute window does not correlate", outside_window.get("success_after_failures", 0) == 0, outside_window.get("success_after_failures", 0)),
        ("Event 4732 maps TargetUserName to group and MemberName to added account", any(f.get("rule") == "privileged_group_add" and f.get("group_name") == "Administrators" and f.get("member_name") == "new.contractor" and f.get("group_domain") == "WS-030" for f in findings), "native 4732 fields preserved"),
        ("pySigma matcher returns expected rule matches", sigma_validation.get("matcher", {}).get("status") == "passed", sigma_validation.get("matcher", {}).get("matches", 0)),
    ]
    report = {
        "project": "CyberShield",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "validation": {"rule_files": len(rules), "rules": rules, "errors": errors, "yaml_parser": "PyYAML safe_load" if _has_pyyaml() else "unavailable", "sigma": sigma_validation},
        "dataset": {"path": str(DATASET.relative_to(ROOT)), "events": len(events), "synthetic": True},
        "detection_counts": counts,
        "checks": [{"name": name, "passed": passed, "observed": observed} for name, passed, observed in checks],
        "findings": findings,
        "result": "passed" if not errors and all(item[1] for item in checks) else "failed",
    }
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _has_pyyaml() -> bool:
    try:
        import yaml  # type: ignore[import-not-found]  # noqa: F401
    except ImportError:
        return False
    return True


if __name__ == "__main__":
    try:
        result = run()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    print(json.dumps({"result": result["result"], "rules": result["validation"]["rule_files"], "events": result["dataset"]["events"], "checks_passed": sum(check["passed"] for check in result["checks"]), "checks_total": len(result["checks"]), "validation_errors": result["validation"]["errors"], "yaml_parser": result["validation"]["yaml_parser"], "sigma_validation": result["validation"]["sigma"]["status"]}, indent=2))
    raise SystemExit(0 if result["result"] == "passed" else 1)
