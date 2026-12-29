"""get-usage-lines-estimated-cost-key-over-ten-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-usage-lines-estimated-cost-key-over-ten-chars-rejected"
GROUP = "validation"
SERVICES = ["bcm-pricing-calculator"]


def _usage(key):
    return [{
        "serviceCode": "AmazonEC2",
        "usageType": "BoxUsage:t3.micro",
        "operation": "RunInstances",
        "key": key,
        "amount": 10.0,
    }]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetUsageLinesEstimatedCost prices a usage line whose key is 10 characters, the documented
    maximum, and refuses one whose key is 11 characters with a ValidationException.
    """
    client = ctx.client("bcm-pricing-calculator")
    at_limit = "a" * 10
    past_limit = "b" * 11

    priced = client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=_usage(at_limit))
    assert priced["errors"] == [], f"a 10-character key returned errors: {priced['errors']!r}"
    keys = [i["key"] for i in priced["lineItems"]]
    assert keys == [at_limit], f"expected the one line keyed with 10 characters, got {keys!r}"
    assert priced["lineItems"][0]["estimatedCost"]["cost"] > 0, f"line not priced: {priced['lineItems']!r}"

    got = _refusal(
        lambda: client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=_usage(past_limit))
    )
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'usage.1.member.key' failed to satisfy constraint: "
        "Member must have length less than or equal to 10",
    ), f"unexpected refusal for an 11-character key: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
