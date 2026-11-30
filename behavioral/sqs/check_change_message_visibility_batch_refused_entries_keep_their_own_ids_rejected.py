"""change-message-visibility-batch-refused-entries-keep-their-own-ids-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-message-visibility-batch-refused-entries-keep-their-own-ids-rejected"
GROUP = "partial-batch"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_JUNK = "no-such-receipt-handle-was-issued"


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangeMessageVisibilityBatch reports each refused entry under its own Id with its own cause and
    applies only the accepted entries: their messages reappear at once, the refused one stays hidden.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ChangeMessageVisibilityBatch.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cmvbid-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    bodies = {"crate-one", "crate-two", "crate-three"}
    for body in sorted(bodies):
        sqs.send_message(QueueUrl=url, MessageBody=body)
    held: dict[str, str] = {}
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 30)
    while not bodies <= set(held):
        if time.monotonic() > deadline:
            raise AssertionError(f"received only {sorted(held)!r} of {sorted(bodies)!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=900
        ).get("Messages", []):
            held[m["Body"]] = m["ReceiptHandle"]

    entries = [
        {"Id": "r3", "ReceiptHandle": held["crate-three"], "VisibilityTimeout": 0},
        {"Id": "r1", "ReceiptHandle": held["crate-one"], "VisibilityTimeout": 43201},
        {"Id": "rj", "ReceiptHandle": _JUNK, "VisibilityTimeout": 0},
        {"Id": "r2", "ReceiptHandle": held["crate-two"], "VisibilityTimeout": 0},
    ]
    resp = sqs.change_message_visibility_batch(QueueUrl=url, Entries=entries)

    ok = sorted(s["Id"] for s in resp.get("Successful", []))
    assert ok == ["r2", "r3"], f"Successful Ids {ok!r}, expected r2 and r3"
    rows = {f["Id"]: (f["Code"], f.get("Message"), f["SenderFault"]) for f in resp["Failed"]}
    want = {
        "r1": (
            "InvalidParameterValue",
            "Value 43201 for parameter VisibilityTimeout is invalid. Reason: VisibilityTimeout "
            "must be an integer between 0 and 43200.",
            True,
        ),
        "rj": ("ReceiptHandleIsInvalid", "The input receipt handle is invalid.", True),
    }
    assert len(resp["Failed"]) == 2, f"Failed has {len(resp['Failed'])} rows, expected 2"
    for eid, row in want.items():
        assert rows.get(eid) == row, f"entry {eid!r}: Failed row {rows.get(eid)!r}, expected {row!r}"

    # The accepted entries made their messages visible now; the refused one keeps its 900 s hold.
    seen: list[str] = []
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 20)
    while not {"crate-two", "crate-three"} <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"received only {seen!r}; crate-two and crate-three were made visible")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=900
        ).get("Messages", []):
            seen.append(m["Body"])
    assert sorted(seen) == ["crate-three", "crate-two"], (
        f"received {seen!r}; crate-one should still be hidden by its refused change"
    )

    # The refused entry's legal neighbour, on the same handle, is accepted and takes effect.
    fix = sqs.change_message_visibility_batch(
        QueueUrl=url,
        Entries=[{"Id": "r1", "ReceiptHandle": held["crate-one"], "VisibilityTimeout": 0}],
    )
    assert not fix.get("Failed", []), f"the in-range change was refused: {fix['Failed']!r}"
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 15)
    while "crate-one" not in seen:
        if time.monotonic() > deadline:
            raise AssertionError(f"crate-one never reappeared after its accepted change; saw {seen!r}")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            seen.append(m["Body"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
