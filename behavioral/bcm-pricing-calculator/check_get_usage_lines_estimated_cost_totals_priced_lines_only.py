"""get-usage-lines-estimated-cost-totals-priced-lines-only."""
from __future__ import annotations

import math

from behavioral_harness import tags

CHECK = "get-usage-lines-estimated-cost-totals-priced-lines-only"
GROUP = "data-plane"
SERVICES = ["bcm-pricing-calculator"]

_SERVICE = "AmazonEC2"
_USAGE_TYPE = "BoxUsage:t3.micro"
_OPERATION = "RunInstances"
_UNKNOWN_USAGE_TYPE = "NoSuchUsageTypeForPricing"


def _line(key, amount, usage_type=_USAGE_TYPE):
    return {
        "serviceCode": _SERVICE,
        "usageType": usage_type,
        "operation": _OPERATION,
        "key": key,
        "amount": amount,
    }


def _close(a, b):
    return math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-9)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetUsageLinesEstimatedCost prices each line in proportion to its amount, reports an unpriceable
    line under errors by its key, and totals only the priced lines; a line priced alone costs the same.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_AWSBCMPricingCalculator_GetUsageLinesEstimatedCost.html
    """
    client = ctx.client("bcm-pricing-calculator")

    mixed = client.get_usage_lines_estimated_cost(
        rateType="BEFORE_DISCOUNTS",
        usage=[_line("base", 24.0), _line("twice", 48.0), _line("unknown", 5.0, _UNKNOWN_USAGE_TYPE)],
    )
    assert mixed.get("rateType") == "BEFORE_DISCOUNTS", f"expected rateType echoed, got {mixed.get('rateType')!r}"
    assert mixed.get("currency") == "USD", f"expected currency USD, got {mixed.get('currency')!r}"

    items = {i["key"]: i for i in mixed["lineItems"]}
    assert set(items) == {"base", "twice"}, f"expected priced keys base and twice, got {sorted(items)!r}"
    errors = mixed["errors"]
    assert [e["key"] for e in errors] == ["unknown"], f"expected one error keyed unknown, got {errors!r}"
    err = errors[0]
    echoed = (err["serviceCode"], err["usageType"], err["operation"])
    assert echoed == (_SERVICE, _UNKNOWN_USAGE_TYPE, _OPERATION), f"error line does not echo its input: {err!r}"
    got = (err["errorCode"], err["errorMessage"])
    assert got == (
        "BAD_REQUEST",
        "No matching usage found for the provided ServiceCode, UsageType, and Operation. "
        "Check your inputs and try again.",
    ), f"unexpected error for the unpriceable line: {got!r}"

    for key, amount in (("base", 24.0), ("twice", 48.0)):
        item = items[key]
        echoed = (item["serviceCode"], item["usageType"], item["operation"])
        assert echoed == (_SERVICE, _USAGE_TYPE, _OPERATION), f"line {key} does not echo its input: {item!r}"
        est = item["estimatedCost"]
        assert _close(est["usageAmount"], amount), f"line {key} usageAmount {est['usageAmount']!r} != {amount}"
        assert est["currency"] == "USD", f"line {key} currency {est['currency']!r}"
        assert est["cost"] > 0, f"line {key} priced at {est['cost']!r}, expected a positive cost"

    base_cost = items["base"]["estimatedCost"]["cost"]
    twice_cost = items["twice"]["estimatedCost"]["cost"]
    assert items["base"]["estimatedCost"]["usageUnit"] == items["twice"]["estimatedCost"]["usageUnit"], (
        f"one usage type priced in two units: {items!r}"
    )
    assert _close(twice_cost, 2 * base_cost), f"48 h cost {twice_cost!r} is not twice the 24 h cost {base_cost!r}"
    assert _close(mixed["totalCost"], base_cost + twice_cost), (
        f"totalCost {mixed['totalCost']!r} != sum of priced lines {base_cost + twice_cost!r}"
    )

    alone = client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=[_line("solo", 24.0)])
    assert alone["errors"] == [], f"a single priceable line returned errors: {alone['errors']!r}"
    solo = [i for i in alone["lineItems"] if i["key"] == "solo"]
    assert len(solo) == 1, f"expected one line item keyed solo, got {alone['lineItems']!r}"
    solo_cost = solo[0]["estimatedCost"]["cost"]
    assert _close(solo_cost, base_cost), f"the line priced alone costs {solo_cost!r}, in a batch {base_cost!r}"
    assert _close(alone["totalCost"], solo_cost), f"totalCost {alone['totalCost']!r} != its one line {solo_cost!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
