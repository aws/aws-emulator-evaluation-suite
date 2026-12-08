"""standard-queue-batch-entry-malformed-group-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-entry-malformed-group-id-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]

_BAD_GROUP = "shard 4"
_GOOD_GROUP = "shard-4"
# The batch entry's reason ends without the period the single-send refusal carries.
_ENTRY_REFUSAL = (
    "MessageGroupId can only include alphanumeric and punctuation characters. 1 to 128 in length"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _receive(sqs, url: str) -> dict[str, str | None]:
    """Body to surfaced MessageGroupId for one receive of up to ten messages, each deleted."""
    seen: dict[str, str | None] = {}
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                 MessageSystemAttributeNames=["MessageGroupId"]).get("Messages", []):
        seen[m["Body"]] = m.get("Attributes", {}).get("MessageGroupId")
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SendMessageBatch to a standard queue fails an entry whose MessageGroupId holds a space on its
    own, as a sender fault; the entry beside it and the id's legal neighbour deliver with their ids.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-stdbatchgrp-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    mixed = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "ungrouped", "MessageBody": "kept-ungrouped"},
        {"Id": "spaced", "MessageBody": "refused-spaced", "MessageGroupId": _BAD_GROUP},
    ])
    failed = mixed.get("Failed", [])
    assert [f["Id"] for f in failed] == ["spaced"], (
        f"exactly the 'spaced' entry must fail; Failed was {failed!r}"
    )
    got = (failed[0]["Code"], failed[0]["Message"])
    assert got == ("InvalidParameterValue", _ENTRY_REFUSAL), (
        f"expected ('InvalidParameterValue', {_ENTRY_REFUSAL!r}), got {got!r}"
    )
    assert failed[0]["SenderFault"] is True, (
        f"the refused entry must be a sender fault; SenderFault was {failed[0]['SenderFault']!r}"
    )
    kept = [e["Id"] for e in mixed.get("Successful", [])]
    assert kept == ["ungrouped"], f"the entry beside it must succeed alone; Successful ids {kept!r}"

    # legal neighbour: the same group id with the space replaced by punctuation
    control = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "spaced", "MessageBody": "accepted-hyphenated", "MessageGroupId": _GOOD_GROUP},
    ])
    assert control.get("Failed", []) == [], f"the control entry failed: {control['Failed']!r}"

    seen: dict[str, str | None] = {}
    started = time.monotonic()
    first_at = None
    while len(seen) < 2 and time.monotonic() < started + 30:
        got = _receive(sqs, url)
        if got and first_at is None:
            first_at = time.monotonic() - started
        seen.update(got)
    # hold on past the expected two, so a delivered refused entry is caught
    hold_until = time.monotonic() + max(10.0, 3 * (first_at or 0.0))
    while time.monotonic() < hold_until:
        seen.update(_receive(sqs, url))
    expected = {"kept-ungrouped": None, "accepted-hyphenated": _GOOD_GROUP}
    assert seen == expected, (
        f"the queue must hold the surviving entry and the control with its group id, and never "
        f"the refused entry; received {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
