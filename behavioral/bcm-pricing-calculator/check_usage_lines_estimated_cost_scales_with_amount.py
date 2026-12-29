"""usage-lines-estimated-cost-scales-with-amount."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "usage-lines-estimated-cost-scales-with-amount"
GROUP = "estimation"
SERVICES = ["bcm-pricing-calculator"]

NO_MATCH = (
    "No matching usage found for the provided ServiceCode, UsageType, and Operation. "
    "Check your inputs and try again."
)
# Line costs are reported to the cent, so a derived relation holds within one cent per line.
CENT = 0.01


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetUsageLinesEstimatedCost prices each line in proportion to its amount, totals the priced
    lines, and reports an unmatched line under errors by its key instead of failing the request.
    """
    client = ctx.client("bcm-pricing-calculator")
    storage = {"serviceCode": "AmazonS3", "usageType": "TimedStorage-ByteHrs",
               "operation": "StandardStorage"}
    unmatched = {"serviceCode": "AmazonEC2", "usageType": "sim2real-NoUsage",
                 "operation": "sim2real-NoOp"}
    got = client.get_usage_lines_estimated_cost(
        rateType="BEFORE_DISCOUNTS",
        usage=[
            {**storage, "key": "base", "amount": 100.0},
            {**storage, "key": "triple", "amount": 300.0},
            {**storage, "key": "none", "amount": 0.0},
            {**unmatched, "key": "stray", "amount": 5.0},
        ],
    )

    assert got.get("rateType") == "BEFORE_DISCOUNTS", f"rateType came back {got.get('rateType')!r}"
    assert got.get("currency") == "USD", f"currency came back {got.get('currency')!r}"
    lines = {item["key"]: item for item in got.get("lineItems", [])}
    assert set(lines) == {"base", "triple", "none"}, f"priced line keys were {sorted(lines)!r}"

    for key, amount in (("base", 100.0), ("triple", 300.0), ("none", 0.0)):
        cost = lines[key]["estimatedCost"]
        assert cost["usageAmount"] == amount, f"line {key!r} reports usageAmount {cost['usageAmount']!r}"
        assert cost["currency"] == "USD", f"line {key!r} reports currency {cost['currency']!r}"
        echoed = {k: lines[key][k] for k in storage}
        assert echoed == storage, f"line {key!r} echoes {echoed!r}, expected {storage!r}"

    base = lines["base"]["estimatedCost"]["cost"]
    triple = lines["triple"]["estimatedCost"]["cost"]
    none = lines["none"]["estimatedCost"]["cost"]
    assert base > 0, f"100 GB-month of standard storage was priced at {base!r}"
    assert none == 0, f"a zero amount was priced at {none!r}"
    assert abs(triple - 3 * base) <= 3 * CENT, (
        f"three times the amount cost {triple!r}, expected about 3 x {base!r}"
    )
    units = {lines[k]["estimatedCost"]["usageUnit"] for k in lines}
    assert len(units) == 1, f"lines of one usage type report different units {sorted(units)!r}"

    total = got.get("totalCost")
    assert abs(total - (base + triple + none)) <= 3 * CENT, (
        f"totalCost {total!r} is not the sum of the priced lines {base!r} + {triple!r} + {none!r}"
    )

    errors = got.get("errors", [])
    assert [e["key"] for e in errors] == ["stray"], f"errors carried keys {[e['key'] for e in errors]!r}"
    stray = errors[0]
    assert (stray["errorCode"], stray["errorMessage"]) == ("BAD_REQUEST", NO_MATCH), (
        f"the unmatched line was reported as {(stray['errorCode'], stray['errorMessage'])!r}"
    )
    assert {k: stray[k] for k in unmatched} == unmatched, f"the error entry echoes {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
