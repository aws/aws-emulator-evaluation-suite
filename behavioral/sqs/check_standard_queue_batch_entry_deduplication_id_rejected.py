"""standard-queue-batch-entry-deduplication-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-entry-deduplication-id-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]

_TOKEN = "invoice-0091"
# The batch entry's refusal carries only the reason, unlike the single-send refusal.
_ENTRY_REFUSAL = "The request include parameter that is not valid for this queue type"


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


def _receive(sqs, url: str) -> list[str]:
    """Bodies of one receive of up to ten messages, each deleted once read."""
    bodies = []
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=2).get("Messages", []):
        bodies.append(m["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return bodies


def _drain(sqs, url: str, want: int) -> list[str]:
    """Bodies received until ``want`` arrived (at most 30 s), then over a hold window sized from
    how long the first arrival took, so an extra message is caught rather than left behind."""
    bodies: list[str] = []
    started = time.monotonic()
    first_at = None
    while len(bodies) < want and time.monotonic() < started + 30:
        got = _receive(sqs, url)
        if got and first_at is None:
            first_at = time.monotonic() - started
        bodies.extend(got)
    hold_until = time.monotonic() + max(10.0, 3 * (first_at or 0.0))
    while time.monotonic() < hold_until:
        bodies.extend(_receive(sqs, url))
    return bodies


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SendMessageBatch to a standard queue fails an entry carrying MessageDeduplicationId on its
    own, as a sender fault, while the entry beside it and the same entry without the id deliver."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-stdbatchdd-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    mixed = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "plain", "MessageBody": "kept-plain"},
        {"Id": "tokened", "MessageBody": "refused-tokened", "MessageDeduplicationId": _TOKEN},
    ])
    failed = mixed.get("Failed", [])
    assert [f["Id"] for f in failed] == ["tokened"], (
        f"exactly the 'tokened' entry must fail; Failed was {failed!r}"
    )
    got = (failed[0]["Code"], failed[0]["Message"])
    assert got == ("InvalidParameterValue", _ENTRY_REFUSAL), (
        f"expected ('InvalidParameterValue', {_ENTRY_REFUSAL!r}), got {got!r}"
    )
    assert failed[0]["SenderFault"] is True, (
        f"the refused entry must be a sender fault; SenderFault was {failed[0]['SenderFault']!r}"
    )
    kept = [e["Id"] for e in mixed.get("Successful", [])]
    assert kept == ["plain"], f"the entry without the id must succeed alone; Successful ids {kept!r}"

    # legal neighbour: the refused entry without its deduplication id
    control = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "tokened", "MessageBody": "accepted-untokened"},
    ])
    assert control.get("Failed", []) == [], f"the control entry failed: {control['Failed']!r}"
    assert [e["Id"] for e in control["Successful"]] == ["tokened"], (
        f"the control entry must succeed; Successful was {control['Successful']!r}"
    )

    bodies = sorted(_drain(sqs, url, 2))
    assert bodies == ["accepted-untokened", "kept-plain"], (
        f"the queue must hold the surviving entry and the control, never the refused entry; "
        f"received {bodies!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
