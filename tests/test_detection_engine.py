import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cybershield_runner", ROOT / "tools" / "validate_and_test.py")
runner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(runner)


class DetectionEngineTests(unittest.TestCase):
    def test_dataset_has_expected_positive_and_negative_detections(self) -> None:
        counts, findings = runner.evaluate(runner.load_events())
        self.assertEqual(counts["repeated_failed_logons"], 1)
        self.assertEqual(counts["success_after_failures"], 1)
        self.assertEqual(counts["suspicious_powershell"], 1)
        self.assertEqual(counts["new_user_account"], 1)
        self.assertEqual(counts["privileged_group_add"], 1)
        self.assertFalse(any(item.get("timestamp") == "2026-01-14T08:10:00Z" for item in findings))
        group_hit = next(item for item in findings if item["rule"] == "privileged_group_add")
        self.assertEqual(group_hit["group_name"], "Administrators")
        self.assertEqual(group_hit["member_name"], "new.contractor")
        self.assertEqual(group_hit["group_domain"], "WS-030")

    def test_auth_correlation_requires_five_failures_same_source_and_account_within_window(self) -> None:
        events = runner.load_events()
        failures = [event for event in events if event["EventID"] == 4625]
        success = next(event for event in events if event["EventID"] == 4624 and event["computer"] == "WS-014.invalid")
        self.assertEqual(len(failures), 5)
        counts, _ = runner.evaluate(failures + [success])
        self.assertEqual(counts["repeated_failed_logons"], 1)
        self.assertEqual(counts["success_after_failures"], 1)

        for field, value in (("IpAddress", "203.0.113.9"), ("TargetUserName", "another.user")):
            mismatched_success = dict(success)
            mismatched_success[field] = value
            mismatched_counts, _ = runner.evaluate(failures + [mismatched_success])
            self.assertEqual(mismatched_counts.get("success_after_failures", 0), 0, field)

        late_success = dict(success)
        late_success["timestamp"] = "2026-01-14T08:08:00Z"
        late_success["_time"] = runner.datetime.fromisoformat("2026-01-14T08:08:00+00:00")
        late_counts, _ = runner.evaluate(failures + [late_success])
        self.assertEqual(late_counts.get("success_after_failures", 0), 0)

        below_threshold, _ = runner.evaluate(failures[:4])
        self.assertEqual(below_threshold.get("repeated_failed_logons", 0), 0)

    def test_rule_inventory_and_required_metadata(self) -> None:
        files = list(runner.RULE_DIR.glob("*.yml"))
        self.assertEqual(len(files), 7)  # five use cases plus their event/correlation helper rules
        for path in files:
            errors, _, parse_status = runner.validate_rule_file(path)
            self.assertEqual(errors, [], path.name)
            self.assertEqual(parse_status, "passed", path.name)

    def test_pysigma_loads_and_resolves_correlation_references(self) -> None:
        report = runner.validate_sigma_collection()
        self.assertEqual(report["status"], "passed", report)
        self.assertEqual(report["rules_loaded"], 7)
        self.assertEqual(report["correlations"], 2)
        self.assertEqual(report["references_resolved"], 7)
        self.assertEqual(report["matcher"]["matches"], 12)
        self.assertTrue(report["matcher"]["ordinary_success_negative"])


if __name__ == "__main__":
    unittest.main()
