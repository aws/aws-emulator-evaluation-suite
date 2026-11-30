"""describe-maintenance-windows-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-maintenance-windows-unissued-next-token-rejected"
GROUP = "maintenance-windows"
SERVICES = ["ssm"]


def _gone_ok(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DoesNotExistException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeMaintenanceWindows follows the NextToken it issued but refuses one it never issued,
    so a caller cannot resume a listing from a forged position.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DescribeMaintenanceWindows.html
    """
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-mw-tok-")
    for i in range(11):
        wid = ssm.create_maintenance_window(
            Name=f"{prefix}-{i:02d}",
            Schedule="rate(14 days)",
            Duration=1,
            Cutoff=0,
            AllowUnassociatedTargets=False,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["WindowId"]
        ctx.on_cleanup(lambda w=wid: _gone_ok(lambda: ssm.delete_maintenance_window(WindowId=w)))

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left / 3)))
    while True:
        first = ssm.describe_maintenance_windows(MaxResults=10)
        issued = first.get("NextToken")
        if issued:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"11 windows exist yet a page of 10 issued no NextToken: {first!r}")
        time.sleep(1.0)

    second = ssm.describe_maintenance_windows(MaxResults=10, NextToken=issued)
    assert second["WindowIdentities"], "the issued NextToken led to an empty page although more windows exist"
    first_ids = {w["WindowId"] for w in first["WindowIdentities"]}
    overlap = first_ids & {w["WindowId"] for w in second["WindowIdentities"]}
    assert not overlap, f"the page after the issued token repeats {len(overlap)} window(s) of the first page"

    forged = base64.b64encode(b"sim2real-unissued-position").decode()
    got = _refusal(lambda: ssm.describe_maintenance_windows(MaxResults=10, NextToken=forged))
    # The refusal carries a ValidationException type with no message text.
    assert got == ("ValidationException", ""), f"unissued NextToken answered {got!r}"

    again = ssm.describe_maintenance_windows(MaxResults=10, NextToken=issued)
    again_ids = [w["WindowId"] for w in again["WindowIdentities"]]
    second_ids = [w["WindowId"] for w in second["WindowIdentities"]]
    assert again_ids == second_ids, (
        f"the issued NextToken, replayed after the refusal, returned {len(again_ids)} window(s) "
        f"instead of the same {len(second_ids)} it returned before"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
