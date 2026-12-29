"""batch-create-workload-estimate-usage-same-client-token-returns-first-items."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-workload-estimate-usage-same-client-token-returns-first-items"
GROUP = "idempotency"
SERVICES = ["bcm-pricing-calculator"]

_UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
_COMPARED = ("id", "key", "serviceCode", "usageType", "operation", "quantity", "cost", "currency")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _usage_ids(client, estimate_id):
    """Every usage line id the estimate lists, across all pages."""
    pages = client.get_paginator("list_workload_estimate_usage").paginate(
        workloadEstimateId=estimate_id
    )
    return [item["id"] for page in pages for item in page["items"]]


def _listed_once_settled(ctx, client, estimate_id, wanted):
    """Poll the usage listing until it holds every id in ``wanted``; return the listed ids."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    ids = []
    while True:
        ids = _usage_ids(client, estimate_id)
        if wanted <= set(ids):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never held {sorted(wanted)!r}; last listed {ids!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A BatchCreateWorkloadEstimateUsage retry with the same client token and body returns the
    first call's usage lines and adds none; a fresh token with that body adds a second line.
    """
    client = ctx.client("bcm-pricing-calculator")
    created = client.create_workload_estimate(
        name=ctx.unique_name("sim2real-idem-"), tags={"sim2real": CHECK}
    )
    estimate_id = created["id"]
    ctx.on_cleanup(
        _teardown(
            lambda i=estimate_id: client.delete_workload_estimate(identifier=i),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(_UUID, estimate_id), f"workload estimate id has shape {estimate_id!r}"

    line = {
        "serviceCode": "AmazonEC2",
        "usageType": "BoxUsage:t3.micro",
        "operation": "RunInstances",
        "key": "web1",
        "usageAccountId": ctx.account,
        "amount": 12.0,
    }
    token = str(uuid.uuid4())

    first = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[line], clientToken=token
    )
    assert first["errors"] == [], f"first call reported errors {first['errors']!r}"
    assert len(first["items"]) == 1, f"first call returned {len(first['items'])} items, expected 1"
    original = first["items"][0]
    assert re.fullmatch(_UUID, original["id"]), f"usage line id has shape {original['id']!r}"
    assert original["key"] == "web1", f"first call echoed key {original['key']!r}, expected 'web1'"
    assert original["quantity"]["amount"] == 12.0, (
        f"first call priced quantity {original['quantity']!r}, expected amount 12.0"
    )

    replay = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[line], clientToken=token
    )
    assert replay["errors"] == [], f"replayed call reported errors {replay['errors']!r}"
    assert len(replay["items"]) == 1, (
        f"replayed call returned {len(replay['items'])} items, expected the 1 of the first call"
    )
    replayed = replay["items"][0]
    for field in _COMPARED:
        assert replayed.get(field) == original.get(field), (
            f"replay {field} is {replayed.get(field)!r}, first call gave {original.get(field)!r}"
        )

    fresh = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[line], clientToken=str(uuid.uuid4())
    )
    assert fresh["errors"] == [], f"fresh-token call reported errors {fresh['errors']!r}"
    assert len(fresh["items"]) == 1, f"fresh-token call returned {len(fresh['items'])} items"
    second_id = fresh["items"][0]["id"]
    assert re.fullmatch(_UUID, second_id), f"second usage line id has shape {second_id!r}"
    assert second_id != original["id"], "a fresh client token returned the first call's line id"

    listed = _listed_once_settled(ctx, client, estimate_id, {original["id"], second_id})
    assert sorted(listed) == sorted([original["id"], second_id]), (
        f"estimate lists {len(listed)} usage lines {listed!r}; expected only the first call's line"
        " and the fresh-token line"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
