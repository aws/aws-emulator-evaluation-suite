"""batch-create-workload-estimate-usage-mixed-priced-and-unpriced-lines."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-workload-estimate-usage-mixed-priced-and-unpriced-lines"
GROUP = "usage"
SERVICES = ["bcm-pricing-calculator"]

# The exact (code, message) a line with no matching priced SKU gets back.
_UNPRICED_ERROR = (
    "BAD_REQUEST",
    "No matching usage found for the provided ServiceCode, UsageType, and Operation. "
    "Check your inputs and try again.",
)
# Estimate statuses that end repricing without a VALID estimate.
_FAILED_STATUSES = ("INVALID", "ACTION_NEEDED")


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One BatchCreateWorkloadEstimateUsage request mixing a priced and an unpriced line
    prices the former, rejects only the latter with its own per-item error, and the
    estimate's total cost settles on the priced line alone.
    """
    client = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-we-")
    account_id = ctx.account

    created = client.create_workload_estimate(name=name)
    estimate_id = created["id"]
    ctx.on_cleanup(lambda: _delete_workload_estimate(client, estimate_id))

    priced_key = "priced"
    unpriced_key = "unpriced"
    batch = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id,
        usage=[
            {
                "key": priced_key,
                "serviceCode": "AmazonS3",
                "usageType": "TimedStorage-ByteHrs",
                "operation": "StandardStorage",
                "usageAccountId": account_id,
                "amount": 100.0,
            },
            {
                "key": unpriced_key,
                "serviceCode": "AmazonEC2",
                "usageType": "sim2real-NotAPricedUsageType",
                "operation": "sim2real-NotAPricedOperation",
                "usageAccountId": account_id,
                "amount": 1.0,
            },
        ],
    )

    assert [item["key"] for item in batch["items"]] == [priced_key], (
        f"expected only {priced_key!r} to come back priced, got items {batch['items']!r}"
    )
    priced_item = batch["items"][0]
    assert priced_item["status"] == "VALID", (
        f"expected the priced line's status to be VALID, got {priced_item['status']!r}"
    )
    assert priced_item["cost"] == 2.3, f"expected the priced line's cost to be 2.3, got {priced_item['cost']!r}"
    assert priced_item["currency"] == "USD", (
        f"expected the priced line's currency to be USD, got {priced_item['currency']!r}"
    )
    priced_item_id = priced_item["id"]

    assert [err["key"] for err in batch["errors"]] == [unpriced_key], (
        f"expected only {unpriced_key!r} to be rejected, got errors {batch['errors']!r}"
    )
    rejected = batch["errors"][0]
    actual = (rejected["errorCode"], rejected["errorMessage"])
    assert actual == _UNPRICED_ERROR, f"expected {_UNPRICED_ERROR!r} for the unpriced line, got {actual!r}"

    final = _poll_until(
        lambda: client.get_workload_estimate(identifier=estimate_id),
        # A VALID read can precede repricing, so wait for the priced total or a failed status.
        lambda r: (r["status"] == "VALID" and r.get("totalCost") == 2.3)
        or r["status"] in _FAILED_STATUSES,
        timeout_s=90.0,
        interval_s=3.0,
    )
    assert final["status"] == "VALID", f"expected terminal status VALID, got {final['status']!r}"
    assert final.get("totalCost") == 2.3, (
        f"expected the estimate's total cost to settle on the priced line's 2.3 alone, got {final['totalCost']!r}"
    )
    assert final["costCurrency"] == "USD", f"expected costCurrency USD, got {final['costCurrency']!r}"

    listed = client.list_workload_estimate_usage(workloadEstimateId=estimate_id)["items"]
    assert [item["id"] for item in listed] == [priced_item_id], (
        f"expected the estimate to hold exactly the priced line {priced_item_id!r}, got {listed!r}"
    )
    assert listed[0]["cost"] == 2.3, f"expected the stored line's cost to stay 2.3, got {listed[0]['cost']!r}"


# ===== helpers =====
def _poll_until(probe, predicate, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last value: {last!r})")


def _delete_workload_estimate(client, estimate_id):
    """Delete the estimate unless Get already reports it gone; any other error raises."""
    try:
        client.get_workload_estimate(identifier=estimate_id)
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    client.delete_workload_estimate(identifier=estimate_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
