"""What the review of the generated tools decided."""

from threatlocker_mcp.tools import generated_writes as W
from threatlocker_mcp.tools.generated import EXCLUDED, NEVER_SERVED, SERVED
from threatlocker_mcp.tools.generated_ops import OPS


def test_every_class_is_served_and_nothing_is_held_back_for_a_secret():
    assert SERVED == ("read", "restricted_read", "write", "high_risk")
    assert NEVER_SERVED == frozenset()
    assert sum(op["cls"] in SERVED and op["name"] not in EXCLUDED for op in OPS) == 87


def test_a_report_of_unknown_content_is_served_with_the_usual_scrubbing():
    """ReportGetDynamicData runs any report by id, so nothing says what comes back; it is a restricted read."""
    (op,) = [op for op in OPS if op["path"].endswith("/ReportGetDynamicData")]
    assert op["cls"] == "restricted_read" and op["status"] == "ready" and op["name"] not in W.REVEALS


def test_only_superseded_or_duplicate_operations_are_excluded():
    assert len(EXCLUDED) == 7
    assert {op["status"] for op in OPS if op["name"] in EXCLUDED} == {"gone", "duplicate"}
    assert {op["status"] for op in OPS if op["name"] not in EXCLUDED} == {"ready"}
