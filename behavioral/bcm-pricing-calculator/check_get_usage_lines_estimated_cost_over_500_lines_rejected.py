"""get-usage-lines-estimated-cost-over-500-lines-rejected."""
from __future__ import annotations

import math

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-usage-lines-estimated-cost-over-500-lines-rejected"
GROUP = "limit"
SERVICES = ["bcm-pricing-calculator"]

_MAX_LINES = 500


def _lines(count):
    return [
        {
            "serviceCode": "AmazonEC2",
            "usageType": "BoxUsage:t3.micro",
            "operation": "RunInstances",
            "key": f"L{n}",
            "amount": 1.0,
        }
        for n in range(count)
    ]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetUsageLinesEstimatedCost prices a request of 500 usage lines, the documented maximum, totalling
    every line, and refuses a request of 501 lines with a ValidationException.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_AWSBCMPricingCalculator_GetUsageLinesEstimatedCost.html
    """
    client = ctx.client("bcm-pricing-calculator")

    full = client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=_lines(_MAX_LINES))
    assert full["errors"] == [], f"500 priceable lines returned errors: {full['errors'][:3]!r}"
    keys = {i["key"] for i in full["lineItems"]}
    assert keys == {f"L{n}" for n in range(_MAX_LINES)}, f"expected 500 distinct priced keys, got {len(keys)}"
    costs = {i["estimatedCost"]["cost"] for i in full["lineItems"]}
    assert len(costs) == 1 and min(costs) > 0, f"identical lines priced differently or not at all: {sorted(costs)[:5]!r}"
    unit = costs.pop()
    assert math.isclose(full["totalCost"], _MAX_LINES * unit, rel_tol=1e-9), (
        f"totalCost {full['totalCost']!r} != 500 x line cost {unit!r}"
    )

    got = _refusal(
        lambda: client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=_lines(_MAX_LINES + 1))
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'usage' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_LINES}",
    ), f"unexpected refusal for 501 usage lines: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
