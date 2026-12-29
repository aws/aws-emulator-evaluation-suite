"""batch-update-workload-estimate-usage-off-pattern-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-update-workload-estimate-usage-off-pattern-id-rejected"
GROUP = "validation"
SERVICES = ["bcm-pricing-calculator"]

_ID_PATTERN = "[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


def _line(pc, estimate_id: str, usage_id: str) -> dict | None:
    """The estimate's usage line with ``usage_id``, read through the paged listing."""
    for page in pc.get_paginator("list_workload_estimate_usage").paginate(
        workloadEstimateId=estimate_id
    ):
        for item in page["items"]:
            if item["id"] == usage_id:
                return item
    return None


def _wait_line(ctx, pc, estimate_id: str, usage_id: str, amount: float) -> dict:
    """Poll until the usage line shows ``amount`` and a settled cost status."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 30.0))
    deadline = time.monotonic() + budget
    last = None
    while True:
        last = _line(pc, estimate_id, usage_id)
        if last is not None and last["quantity"]["amount"] == amount and last["status"] != "STALE":
            return last
        if time.monotonic() > deadline:
            raise AssertionError(
                f"usage line never showed amount {amount!r} with a settled status; last read {last!r}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchUpdateWorkloadEstimateUsage refuses an entry id off the lowercase-UUID pattern with a
    ValidationException and leaves the line unchanged; the same line's well-formed id updates it.
    """
    pc = ctx.client("bcm-pricing-calculator")
    name = ctx.unique_name("sim2real-behav-weid-")

    created = pc.create_workload_estimate(name=name, tags={"sim2real": CHECK})
    estimate_id = created["id"]
    ctx.on_cleanup(
        _teardown(lambda e=estimate_id: pc.delete_workload_estimate(identifier=e),
                  "ResourceNotFoundException")
    )
    assert re.fullmatch(_ID_PATTERN, estimate_id), f"estimate id has an unexpected form: {estimate_id!r}"

    added = pc.batch_create_workload_estimate_usage(
        workloadEstimateId=estimate_id,
        usage=[{
            "serviceCode": "AmazonEC2",
            "usageType": "BoxUsage:t3.small",
            "operation": "RunInstances",
            "key": "line1",
            "usageAccountId": ctx.account,
            "amount": 12.0,
        }],
    )
    assert added["errors"] == [], f"adding the usage line returned errors: {added['errors']!r}"
    assert len(added["items"]) == 1, f"expected one added line, got {added['items']!r}"
    usage_id = added["items"][0]["id"]
    assert re.fullmatch(_ID_PATTERN, usage_id), f"usage id has an unexpected form: {usage_id!r}"
    _wait_line(ctx, pc, estimate_id, usage_id, 12.0)

    # Same line, same length: only the letter case breaks the pattern.
    off_pattern = usage_id.upper()
    assert off_pattern != usage_id, f"usage id {usage_id!r} holds no letter to change case"
    code, message = _refusal(
        lambda: pc.batch_update_workload_estimate_usage(
            workloadEstimateId=estimate_id, usage=[{"id": off_pattern, "amount": 40.0}]
        )
    )
    expected = (
        "1 validation error detected: Value at 'usage.1.member.id' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_ID_PATTERN}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"off-pattern id gave {(code, message)!r}, expected {('ValidationException', expected)!r}"
    )

    unchanged = _line(pc, estimate_id, usage_id)
    assert unchanged is not None, "the usage line vanished after the refused update"
    assert unchanged["quantity"]["amount"] == 12.0, (
        f"the refused update changed the amount to {unchanged['quantity']['amount']!r}, expected 12.0"
    )

    updated = pc.batch_update_workload_estimate_usage(
        workloadEstimateId=estimate_id, usage=[{"id": usage_id, "amount": 40.0}]
    )
    assert updated["errors"] == [], f"the well-formed id was refused: {updated['errors']!r}"
    assert [i["id"] for i in updated["items"]] == [usage_id], (
        f"update answered items {[i['id'] for i in updated['items']]!r}, expected the one line"
    )
    final = _wait_line(ctx, pc, estimate_id, usage_id, 40.0)
    assert final["usageType"] == "BoxUsage:t3.small", f"line usage type became {final['usageType']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
