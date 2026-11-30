"""delete-message-batch-refused-entries-keep-their-own-ids-and-messages-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-message-batch-refused-entries-keep-their-own-ids-and-messages-rejected"
GROUP = "partial-batch"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_JUNK = "this-string-was-never-issued-as-a-handle"


def _budget_s(ctx, cap_s: float, reserve_s: float = 0.0) -> float:
    """A wait bounded by cap_s and by the runner's remaining time less reserve_s, at least 1 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - reserve_s))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_with(ctx, sqs, label: str, bodies: list[str]) -> str:
    name = ctx.unique_name(f"sim2real-dmbid-{label}-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_GONE))
    for body in bodies:
        sqs.send_message(QueueUrl=url, MessageBody=body)
    return url


def _take(ctx, sqs, url: str, bodies: set[str], hide_s: int) -> dict[str, str]:
    """Receive until every body in ``bodies`` is in hand; map body -> receipt handle."""
    held: dict[str, str] = {}
    deadline = time.monotonic() + _budget_s(ctx, 90.0, 30)
    while not bodies <= set(held):
        if time.monotonic() > deadline:
            raise AssertionError(f"received only {sorted(held)!r} of {sorted(bodies)!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=hide_s
        ).get("Messages", []):
            held[m["Body"]] = m["ReceiptHandle"]
    return held


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteMessageBatch reports each refused entry under its own request Id with a message about
    its own handle, wherever it sits in the batch, and deletes exactly the accepted entries' messages.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_DeleteMessageBatch.html
    """
    sqs = ctx.client("sqs")
    mine = _queue_with(ctx, sqs, "mine", ["own-alpha", "own-beta"])
    theirs = _queue_with(ctx, sqs, "theirs", ["other-gamma", "other-delta"])
    own = _take(ctx, sqs, mine, {"own-alpha", "own-beta"}, hide_s=120)
    other = _take(ctx, sqs, theirs, {"other-gamma", "other-delta"}, hide_s=3)

    entries = [
        {"Id": "z-delta", "ReceiptHandle": other["other-delta"]},
        {"Id": "m-alpha", "ReceiptHandle": own["own-alpha"]},
        {"Id": "q-junk", "ReceiptHandle": _JUNK},
        {"Id": "b-gamma", "ReceiptHandle": other["other-gamma"]},
        {"Id": "k-beta", "ReceiptHandle": own["own-beta"]},
    ]
    resp = sqs.delete_message_batch(QueueUrl=mine, Entries=entries)

    ok = [s["Id"] for s in resp.get("Successful", [])]
    assert sorted(ok) == ["k-beta", "m-alpha"], f"Successful Ids {ok!r}, expected k-beta and m-alpha"
    failed = {f["Id"]: (f["Code"], f.get("Message"), f["SenderFault"]) for f in resp["Failed"]}
    want = {
        "z-delta": ("ReceiptHandleIsInvalid",
                    f'The receipt handle "{other["other-delta"]}" is not valid for this queue.', True),
        "q-junk": ("ReceiptHandleIsInvalid", "The input receipt handle is invalid.", True),
        "b-gamma": ("ReceiptHandleIsInvalid",
                    f'The receipt handle "{other["other-gamma"]}" is not valid for this queue.', True),
    }
    assert len(resp["Failed"]) == 3, f"Failed has {len(resp['Failed'])} rows, expected 3"
    for eid, row in want.items():
        assert failed.get(eid) == row, f"entry {eid!r}: Failed row {failed.get(eid)!r}, expected {row!r}"

    # The other queue's messages were untouched: both come back once their visibility lapses.
    back = _take(ctx, sqs, theirs, {"other-gamma", "other-delta"}, hide_s=60)
    assert set(back) == {"other-gamma", "other-delta"}, f"other queue returned {sorted(back)!r}"

    # Only the accepted entries' messages are gone from the addressed queue.
    attrs = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    deadline = time.monotonic() + _budget_s(ctx, 90.0, 20)
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=mine, AttributeNames=attrs)["Attributes"]
        if all(counts[a] == "0" for a in attrs):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"accepted deletes left messages on the queue: {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
