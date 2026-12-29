"""batch-delete-workload-estimate-usage-unknown-id-is-ignored."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-delete-workload-estimate-usage-unknown-id-is-ignored"
GROUP = "state"
SERVICES = ["bcm-pricing-calculator"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _usage_ids(client, estimate_id):
    ids, token = set(), None
    while True:
        page = client.list_workload_estimate_usage(
            workloadEstimateId=estimate_id, **({"nextToken": token} if token else {})
        )
        ids.update(i["id"] for i in page["items"])
        token = page.get("nextToken")
        if not token:
            return ids


def _until(read, done, what, ctx):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 120.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(90.0, left - 30.0))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """BatchDeleteWorkloadEstimateUsage removes only usage added to the estimate: a well-formed id never
    added, or one already deleted, is ignored with no error, while the added line and its cost go.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_AWSBCMPricingCalculator_BatchDeleteWorkloadEstimateUsage.html
    """
    client = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-we-del-")

    estimate = client.create_workload_estimate(name=name, tags={"sim2real": CHECK})
    estimate_id = estimate["id"]
    ctx.on_cleanup(
        _teardown(lambda e=estimate_id: client.delete_workload_estimate(identifier=e), "ResourceNotFoundException")
    )
    assert _UUID.fullmatch(estimate_id), f"workload estimate id has an unexpected shape: {estimate_id!r}"

    added = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id,
        usage=[{
            "serviceCode": "AmazonS3",
            "usageType": "TimedStorage-ByteHrs",
            "operation": "StandardStorage",
            "key": "stored",
            "usageAccountId": ctx.account,
            "amount": 50.0,
        }],
    )
    assert added["errors"] == [], f"adding one priceable usage line returned errors: {added['errors']!r}"
    assert len(added["items"]) == 1, f"expected one added usage line, got {added['items']!r}"
    usage_id = added["items"][0]["id"]
    assert _UUID.fullmatch(usage_id), f"usage id has an unexpected shape: {usage_id!r}"
    line_cost = added["items"][0]["cost"]
    assert line_cost > 0, f"the added line was not priced: {added['items'][0]!r}"
    _until(lambda: _usage_ids(client, estimate_id), lambda ids: usage_id in ids, "the added line to list", ctx)
    _until(
        lambda: client.get_workload_estimate(identifier=estimate_id),
        lambda e: e["status"] == "VALID" and e.get("totalCost") == line_cost,
        "the estimate total to include the added line",
        ctx,
    )

    never_added = str(uuid.uuid4())
    mixed = client.batch_delete_workload_estimate_usage(workloadEstimateId=estimate_id, ids=[usage_id, never_added])
    assert mixed["errors"] == [], f"deleting an added and a never-added id returned errors: {mixed['errors']!r}"

    remaining = _until(
        lambda: _usage_ids(client, estimate_id), lambda ids: usage_id not in ids, "the added line to go", ctx
    )
    assert remaining == set(), f"after the delete the estimate still lists {sorted(remaining)!r}"
    final = _until(
        lambda: client.get_workload_estimate(identifier=estimate_id),
        lambda e: e["status"] == "VALID" and e.get("totalCost") == 0.0,
        "the estimate total to drop to zero",
        ctx,
    )
    assert final["name"] == name, f"the estimate changed name to {final['name']!r}"

    again = client.batch_delete_workload_estimate_usage(workloadEstimateId=estimate_id, ids=[usage_id])
    assert again["errors"] == [], f"deleting an already deleted id returned errors: {again['errors']!r}"
    assert _usage_ids(client, estimate_id) == set(), "a repeated delete brought a usage line back"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
