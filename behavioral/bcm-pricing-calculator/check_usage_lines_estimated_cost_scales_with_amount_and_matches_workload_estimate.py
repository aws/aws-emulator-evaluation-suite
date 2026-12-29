"""usage-lines-estimated-cost-scales-with-amount-and-matches-workload-estimate."""
from __future__ import annotations

import math
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-lines-estimated-cost-scales-with-amount-and-matches-workload-estimate"
GROUP = "pricing"
SERVICES = ["bcm-pricing-calculator"]

_RESOURCE_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")

_SERVICE = "AmazonEC2"
_USAGE_TYPE = "BoxUsage:m5.large"
_OPERATION = "RunInstances"
_UNKNOWN_USAGE_TYPE = "BoxUsage:zz9.nosuchsize"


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


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Line prices scale with the usage amount, the total sums only the priced lines while an
    unknown usage type is reported per line, and a workload estimate prices the same line alike.
    """
    client = ctx.client("bcm-pricing-calculator")
    usage = [
        {"serviceCode": _SERVICE, "usageType": _USAGE_TYPE, "operation": _OPERATION,
         "key": "ten", "amount": 10.0},
        {"serviceCode": _SERVICE, "usageType": _USAGE_TYPE, "operation": _OPERATION,
         "key": "thirty", "amount": 30.0},
        {"serviceCode": _SERVICE, "usageType": _UNKNOWN_USAGE_TYPE, "operation": _OPERATION,
         "key": "unknown", "amount": 5.0},
    ]
    resp = client.get_usage_lines_estimated_cost(rateType="BEFORE_DISCOUNTS", usage=usage)

    assert resp["rateType"] == "BEFORE_DISCOUNTS", f"rateType echoed {resp['rateType']!r}"
    assert resp["currency"] == "USD", f"currency was {resp['currency']!r}, expected 'USD'"
    priced = {i["key"]: i for i in resp["lineItems"]}
    assert sorted(priced) == ["ten", "thirty"], f"priced lines were {sorted(priced)!r}"
    errors = resp["errors"]
    assert [e["key"] for e in errors] == ["unknown"], f"unpriced lines were {errors!r}"
    err = errors[0]
    assert (err["serviceCode"], err["usageType"], err["operation"]) == (
        _SERVICE, _UNKNOWN_USAGE_TYPE, _OPERATION
    ), f"the unpriced line did not echo its billing line: {err!r}"
    assert (err["errorCode"], err["errorMessage"]) == (
        "BAD_REQUEST",
        "No matching usage found for the provided ServiceCode, UsageType, and Operation. "
        "Check your inputs and try again.",
    ), (
        f"the unpriced line reported {err!r}"
    )

    ten = priced["ten"]["estimatedCost"]
    thirty = priced["thirty"]["estimatedCost"]
    assert ten["cost"] > 0.0, f"a priced m5.large hour cost {ten['cost']!r}"
    assert (ten["usageAmount"], thirty["usageAmount"]) == (10.0, 30.0), (
        f"usage amounts echoed {ten['usageAmount']!r} and {thirty['usageAmount']!r}"
    )
    assert ten["usageUnit"] == thirty["usageUnit"], (
        f"one usage type priced in two units: {ten['usageUnit']!r} and {thirty['usageUnit']!r}"
    )
    assert math.isclose(thirty["cost"], 3 * ten["cost"], rel_tol=1e-9), (
        f"30 units cost {thirty['cost']!r}, not three times 10 units' {ten['cost']!r}"
    )
    assert math.isclose(resp["totalCost"], ten["cost"] + thirty["cost"], rel_tol=1e-9), (
        f"totalCost {resp['totalCost']!r} is not the sum of the priced lines "
        f"{ten['cost']!r} + {thirty['cost']!r}"
    )

    name = ctx.unique_name("sim2real-behav-lines-")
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
    added = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id,
        usage=[{"serviceCode": _SERVICE, "usageType": _USAGE_TYPE, "operation": _OPERATION,
                "key": "ten", "usageAccountId": ctx.account, "amount": 10.0}],
    )
    assert added["errors"] == [], f"the workload estimate refused the line: {added['errors']!r}"
    added_ids = [i["id"] for i in added["items"]]
    assert len(added_ids) == 1 and all(
        isinstance(i, str) and _RESOURCE_ID.match(i) for i in added_ids
    ), f"expected one created line with a lower-case UUID id, got {added_ids!r}"
    est = _settled(client, estimate_id, ctx)
    assert est["status"] == "VALID", f"estimate settled {est['status']!r}, expected VALID"
    lines = client.list_workload_estimate_usage(workloadEstimateId=estimate_id)["items"]
    assert len(lines) == 1, f"estimate holds {len(lines)} lines, expected 1"
    assert math.isclose(lines[0]["cost"], ten["cost"], rel_tol=1e-9), (
        f"the estimate priced 10 units at {lines[0]['cost']!r}, the usage-line estimate at "
        f"{ten['cost']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
