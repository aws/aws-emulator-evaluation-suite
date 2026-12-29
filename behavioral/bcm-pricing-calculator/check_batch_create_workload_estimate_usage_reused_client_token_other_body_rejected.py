"""batch-create-workload-estimate-usage-reused-client-token-other-body-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-create-workload-estimate-usage-reused-client-token-other-body-rejected"
GROUP = "idempotency"
SERVICES = ["bcm-pricing-calculator"]

_UUID = r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
_TOKEN_REUSED = (
    "The client token provided was used in a previous different request. "
    "Update the client token and try again."
)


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _amounts_by_id(client, estimate_id):
    """Map each listed usage line id to its quantity amount, across all pages."""
    pages = client.get_paginator("list_workload_estimate_usage").paginate(
        workloadEstimateId=estimate_id
    )
    return {item["id"]: item["quantity"]["amount"] for page in pages for item in page["items"]}


def _poll_listing(ctx, client, estimate_id, wanted):
    """Poll until the listing holds every id in ``wanted``; return the id-to-amount map."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(120.0, left - 60.0))
    while True:
        listed = _amounts_by_id(client, estimate_id)
        if wanted <= set(listed):
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never held {sorted(wanted)!r}; last listed {listed!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchCreateWorkloadEstimateUsage refuses a client token reused with a different usage amount
    with ConflictException and adds no line; the same changed body under a new token is accepted.
    """
    client = ctx.client("bcm-pricing-calculator")
    created = client.create_workload_estimate(
        name=ctx.unique_name("sim2real-tokreuse-"), tags={"sim2real": CHECK}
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
        "key": "app1",
        "usageAccountId": ctx.account,
        "amount": 8.0,
    }
    changed = dict(line, amount=16.0)
    token = str(uuid.uuid4())

    first = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[line], clientToken=token
    )
    assert first["errors"] == [], f"first call reported errors {first['errors']!r}"
    assert len(first["items"]) == 1, f"first call returned {len(first['items'])} items, expected 1"
    first_id = first["items"][0]["id"]
    assert re.fullmatch(_UUID, first_id), f"usage line id has shape {first_id!r}"

    got = _refusal(
        lambda: client.batch_create_workload_estimate_usage(
            workloadEstimateId=estimate_id, usage=[changed], clientToken=token
        )
    )
    assert got == ("ConflictException", _TOKEN_REUSED), (
        f"reusing the token with amount 16.0 gave {got!r}, expected ConflictException"
        f" with {_TOKEN_REUSED!r}"
    )

    held = _poll_listing(ctx, client, estimate_id, {first_id})
    assert held == {first_id: 8.0}, (
        f"after the refused call the estimate lists {held!r}; expected only the first line at 8.0"
    )

    accepted = client.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[changed], clientToken=str(uuid.uuid4())
    )
    assert accepted["errors"] == [], f"new-token call reported errors {accepted['errors']!r}"
    assert len(accepted["items"]) == 1, f"new-token call returned {len(accepted['items'])} items"
    second_id = accepted["items"][0]["id"]
    assert re.fullmatch(_UUID, second_id), f"second usage line id has shape {second_id!r}"
    assert second_id != first_id, "the new-token call returned the first line's id"

    final = _poll_listing(ctx, client, estimate_id, {first_id, second_id})
    assert final == {first_id: 8.0, second_id: 16.0}, (
        f"estimate lists {final!r}; expected the first line at 8.0 and the new line at 16.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
