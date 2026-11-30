"""send-message-batch-every-entry-invalid-answers-with-all-failed-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-every-entry-invalid-answers-with-all-failed-rejected"
GROUP = "partial-batch"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_ALLOWED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"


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


def _counts(sqs, url: str) -> dict[str, str]:
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesDelayed"]
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A SendMessageBatch whose every entry is invalid still answers, Successful empty and each entry
    in Failed under its own Id with its own cause, and enqueues nothing; the entries' legal
    neighbours then enqueue exactly themselves.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-smball-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))

    refused = [
        {"Id": "blank", "MessageBody": ""},
        {"Id": "too-late", "MessageBody": "refused-delayed", "DelaySeconds": 901},
        {"Id": "ctrl-char", "MessageBody": "refused-\x07-bell"},
    ]
    resp = sqs.send_message_batch(QueueUrl=url, Entries=refused)

    # AWS leaves Successful out of the answer when no entry succeeded.
    assert not resp.get("Successful", []), f"invalid entries were accepted: {resp['Successful']!r}"
    rows = {f["Id"]: (f["Code"], f.get("Message"), f["SenderFault"]) for f in resp["Failed"]}
    want = {
        "blank": ("EmptyValue", "No Value Found for SendMessageBatchRequestEntry.1.MessageBody.", True),
        "too-late": (
            "InvalidParameterValue",
            "Value 901 for parameter DelaySeconds is invalid. Reason: DelaySeconds must be >= 0 "
            "and <= 900.",
            True,
        ),
        "ctrl-char": (
            "InvalidMessageContents",
            f"Invalid binary character '#x7' was found in the message body, the set of allowed "
            f"characters is {_ALLOWED}.",
            True,
        ),
    }
    assert len(resp["Failed"]) == 3, f"Failed has {len(resp['Failed'])} rows for 3 entries"
    for eid, row in want.items():
        assert rows.get(eid) == row, f"entry {eid!r}: Failed row {rows.get(eid)!r}, expected {row!r}"

    neighbours = [
        {"Id": "blank", "MessageBody": " "},
        {"Id": "too-late", "MessageBody": "accepted-delayed", "DelaySeconds": 900},
        {"Id": "ctrl-char", "MessageBody": "accepted-\t-tab"},
    ]
    control = sqs.send_message_batch(QueueUrl=url, Entries=neighbours)
    assert not control.get("Failed", []), f"the legal neighbours were refused: {control['Failed']!r}"
    assert sorted(s["Id"] for s in control["Successful"]) == ["blank", "ctrl-char", "too-late"], (
        f"neighbour Successful Ids: {[s['Id'] for s in control['Successful']]!r}"
    )

    # Only the two undelayed neighbours can be received; no refused body ever appears.
    bodies: list[str] = []
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 30)
    while len(bodies) < 2:
        if time.monotonic() > deadline:
            raise AssertionError(f"received only {bodies!r} of the two undelayed neighbours")
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    assert sorted(bodies) == [" ", "accepted-\t-tab"], f"received bodies {bodies!r}"

    # Exactly one message is delayed: the 900 s neighbour, not the refused 901 s entry as well.
    deadline = time.monotonic() + _budget_s(ctx, 60.0, 20)
    while True:
        counts = _counts(sqs, url)
        if counts == {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesDelayed": "1"}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"expected 0 visible and 1 delayed message, the queue reports {counts!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
