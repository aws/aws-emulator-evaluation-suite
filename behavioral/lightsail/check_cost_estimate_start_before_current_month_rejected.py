"""cost-estimate-start-before-current-month-rejected."""
from __future__ import annotations

import datetime as dt

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cost-estimate-start-before-current-month-rejected"
GROUP = "cost-estimate-validation"
SERVICES = ["lightsail"]


def _refusal(fn) -> tuple[str, str]:
    """The code and message of the error ``fn()`` raises; success fails the check."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("GetCostEstimate answered a request naming a resource never created")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cost estimate window that starts one second before the current UTC month is refused,
    naming the month's start; from the month's first second the window passes and the request
    is refused only at the name lookup. No estimate on a real resource is graded here.

    Reference: https://docs.aws.amazon.com/lightsail/2016-11-28/api-reference/API_GetCostEstimate.html
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-lscost-absent-")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    start = now.replace(day=1, hour=0, minute=0, second=0)
    early = start - dt.timedelta(seconds=1)

    code, message = _refusal(
        lambda: ls.get_cost_estimate(resourceName=name, startTime=early, endTime=now)
    )
    assert code == "InvalidInputException", f"an early start time answered code {code!r}"
    expected = (
        "Enter a StartTime that begins during the current month "
        f"{start:%Y-%m-%d %H:%M:%S} +0000 UTC."
    )
    assert message == expected, f"refusal message {message!r}, expected {expected!r}"

    code, message = _refusal(
        lambda: ls.get_cost_estimate(resourceName=name, startTime=start, endTime=now)
    )
    assert code == "InvalidInputException", f"the month-start window answered code {code!r}"
    missing = f"The following resource was not found: {name}."
    assert message == missing, f"month-start window message {message!r}, expected {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
