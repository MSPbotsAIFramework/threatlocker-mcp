"""What the review of the generated reads decided."""

from threatlocker_mcp.tools.generated import SERVED
from threatlocker_mcp.tools.generated_ops import OPS


def test_a_report_of_unknown_content_is_not_served():
    """ReportGetDynamicData runs any report by id, so nothing says what comes back."""
    assert {op["cls"] for op in OPS if op["path"].endswith("/ReportGetDynamicData")} == {"restricted_read"}
    assert "restricted_read" not in SERVED
    assert sum(op["cls"] in SERVED for op in OPS) == 39
