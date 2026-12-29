"""batch-create-workload-estimate-usage-key-over-ten-chars-rejected."""
from __future__ import annotations

import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-workload-estimate-usage-key-over-ten-chars-rejected"
GROUP = "validation"
SERVICES = ["bcm-pricing-calculator"]

_RESOURCE_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

_KEY_AT_LIMIT = "lim0123456"
_KEY_OVER_LIMIT = "over0123456"


def _line(key: str, account: str) -> dict:
    return {
        "serviceCode": "AmazonEC2",
        "usageType": "BoxUsage:t3.small",
        "operation": "RunInstances",
        "key": key,
        "usageAccountId": account,
        "amount": 24.0,
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(client, estimate_id: str, ctx) -> dict:
    """The estimate once it has left UPDATING, polled within the time the check has left."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + min(180.0, max(10.0, left - 30.0))
    while True:
        est = client.get_workload_estimate(identifier=estimate_id)
        if est["status"] != "UPDATING":
            return est
        if time.monotonic() > deadline:
            raise AssertionError(f"estimate still UPDATING at the deadline: {est['status']!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A usage line key is at most 10 characters: an 11-character key is refused and the
    estimate keeps only the 10-character line, whose cost alone makes up the estimate total.
    """
    client = ctx.client("bcm-pricing-calculator")
    account = ctx.account
    name = ctx.unique_name("sim2real-behav-keylen-")

    created = client.create_workload_estimate(
        name=name, rateType="BEFORE_DISCOUNTS", tags={"sim2real": CHECK}
    )
    estimate_id = created["id"]
    ctx.on_cleanup(
        _teardown(
            lambda eid=estimate_id: client.delete_workload_estimate(identifier=eid),
            "ResourceNotFoundException",
        )
    )
    assert isinstance(estimate_id, str) and _RESOURCE_ID.match(estimate_id), (
        f"workload estimate id {estimate_id!r} is not a lower-case UUID"
    )

    accepted = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[_line(_KEY_AT_LIMIT, account)]
    )
    assert accepted["errors"] == [], f"the 10-character key was not accepted: {accepted['errors']!r}"
    keys = [i["key"] for i in accepted["items"]]
    assert keys == [_KEY_AT_LIMIT], f"expected one created line keyed {_KEY_AT_LIMIT!r}, got {keys!r}"
    line_id = accepted["items"][0]["id"]
    assert isinstance(line_id, str) and _RESOURCE_ID.match(line_id), (
        f"usage line id {line_id!r} is not a lower-case UUID"
    )

    got = _refusal(
        lambda: client.batch_create_workload_estimate_usage(
            workloadEstimateId=estimate_id, usage=[_line(_KEY_OVER_LIMIT, account)]
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'usage.1.member.key' failed to satisfy constraint: "
        "Member must have length less than or equal to 10",
    )
    assert got == expected, f"an 11-character key answered {got!r}, expected {expected!r}"

    est = _settled(client, estimate_id, ctx)
    assert est["status"] == "VALID", f"estimate settled {est['status']!r}, expected VALID"

    lines = client.list_workload_estimate_usage(workloadEstimateId=estimate_id)["items"]
    listed = [(i["id"] == line_id, i["usageType"], i["quantity"]["amount"]) for i in lines]
    assert listed == [(True, "BoxUsage:t3.small", 24.0)], (
        f"estimate holds lines {listed!r} as (is the accepted line, usageType, amount), "
        f"expected only the accepted 24-hour t3.small line"
    )
    line_cost = lines[0]["cost"]
    assert line_cost > 0.0, f"the accepted line carries no cost: {line_cost!r}"
    assert math.isclose(est["totalCost"], line_cost, rel_tol=1e-9), (
        f"estimate total {est['totalCost']!r} differs from its one line's cost {line_cost!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
