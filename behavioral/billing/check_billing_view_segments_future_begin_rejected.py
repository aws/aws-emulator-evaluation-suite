"""billing-view-segments-future-begin-rejected."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "billing-view-segments-future-begin-rejected"
GROUP = "billing-view-segments"
SERVICES = ["billing"]


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBillingViewSegments refuses a time range that begins in the future with a
    ValidationException, while the same-length range that ended a month ago is answered.
    """
    billing = ctx.client("billing")
    now = datetime.now(timezone.utc).replace(microsecond=0)

    past_begin = now - timedelta(days=60)
    control = billing.list_billing_view_segments(
        timeRange={"beginDateInclusive": past_begin, "endDateExclusive": past_begin + timedelta(days=30)}
    )
    assert isinstance(control.get("items"), list), f"past range answer had no items list: {control!r}"

    future_begin = now + timedelta(days=30)
    got = _refusal(
        lambda: billing.list_billing_view_segments(
            timeRange={
                "beginDateInclusive": future_begin,
                "endDateExclusive": future_begin + timedelta(days=30),
            }
        )
    )
    assert got == ("ValidationException", "Start timestamp cannot be in the future"), f"future begin answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
