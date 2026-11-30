"""receive-message-max-number-zero-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "receive-message-max-number-zero-rejected"
GROUP = "receive-bounds"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"ReceiveMessage was expected to be refused but returned {answer!r}")


def _depth(sqs, url) -> tuple:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"]), int(attrs["ApproximateNumberOfMessagesNotVisible"])


def _until_depth(sqs, url, want: tuple, budget_s: float = 90.0) -> None:
    """Poll the approximate counters until they read ``want`` (visible, in flight)."""
    deadline = time.monotonic() + budget_s
    last = _depth(sqs, url)
    while last != want:
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counters stayed at {last!r}, expected {want!r}")
        time.sleep(3)
        last = _depth(sqs, url)


def _drop_queue(sqs, url):
    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ReceiveMessage refuses MaxNumberOfMessages 0 and takes nothing in flight, while the lowest
    legal value, 1, hands out exactly one message per call from a queue holding three.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-recv-zero-"),
        Attributes={"VisibilityTimeout": "300"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    bodies = {f"zero-bound-{i}" for i in range(3)}
    sqs.send_message_batch(
        QueueUrl=url, Entries=[{"Id": f"e{i}", "MessageBody": b} for i, b in enumerate(sorted(bodies))]
    )
    _until_depth(sqs, url, (3, 0))

    got = _refusal(lambda: sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=0))
    expected = (
        "InvalidParameterValue",
        "Value 0 for parameter MaxNumberOfMessages is invalid. Reason: Must be between 1 and 10, "
        "if provided.",
    )
    assert got == expected, f"ReceiveMessage with MaxNumberOfMessages 0 answered {got!r}"
    _until_depth(sqs, url, (3, 0))

    taken = []
    for _ in range(3):
        deadline = time.monotonic() + 60
        batch = []
        while not batch and time.monotonic() < deadline:
            batch = sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5
            ).get("Messages", [])
        assert len(batch) == 1, f"MaxNumberOfMessages 1 returned {len(batch)} message(s)"
        taken.append(batch[0])
    assert {m["Body"] for m in taken} == bodies, (
        f"three single receives returned bodies {sorted(m['Body'] for m in taken)!r}"
    )
    _until_depth(sqs, url, (0, 3))
    for msg in taken:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    _until_depth(sqs, url, (0, 0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
