"""fifo-receive-attempt-retry-after-visibility-expiry-rejected."""
from __future__ import annotations

import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-attempt-retry-after-visibility-expiry-rejected"
GROUP = "receive-attempt"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_HIDE_S = 6


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the retry to be refused, but it returned {result!r}")


def _message_id(value, what: str) -> str:
    """A MessageId as documented: a non-empty string of at most 100 characters."""
    assert isinstance(value, str) and 0 < len(value) <= 100, f"{what} had MessageId {value!r}"
    return value


def _one(resp: dict, what: str) -> dict:
    msgs = resp.get("Messages", [])
    assert len(msgs) == 1, f"{what} returned {len(msgs)} message(s): {msgs!r}"
    return msgs[0]


# timing:real-time — visibility: 6 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html
@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A FIFO ReceiveRequestAttemptId replays its receive only while the batch is invisible: once
    the visibility timeout lapses the retry is refused, and the message is received afresh with
    a new receipt handle and a higher receive count.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-attvis-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true",
                    "VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert urlparse(url).path == f"/{ctx.account}/{name}", f"CreateQueue answered the URL {url!r}"

    sent = sqs.send_message(QueueUrl=url, MessageBody="lone-message", MessageGroupId="jobs")
    sent_id = _message_id(sent.get("MessageId"), "the SendMessage response")

    attempt = ctx.unique_name("attempt-")

    def receive():
        return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, VisibilityTimeout=_HIDE_S,
                                   ReceiveRequestAttemptId=attempt,
                                   MessageSystemAttributeNames=["ApproximateReceiveCount"])

    first = _one(receive(), "the first receive")
    assert _message_id(first.get("MessageId"), "the first receive") == sent_id, (
        "the first receive did not carry the id SendMessage returned"
    )
    handle = first["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, f"receipt handle was {handle!r}"
    assert first["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"the first receive carried {first['Attributes']!r}"
    )

    replay = _one(receive(), "the identical retry inside the visibility timeout")
    replayed_at = time.monotonic()
    assert replay["MessageId"] == first["MessageId"], (
        "the identical retry inside the visibility timeout did not replay the original receive"
    )

    # Wait until the timeout the retry restarted has run out and the queue counts the message
    # as visible again.
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(10.0, min(120.0, left - 60)))
    while True:
        visible = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"]
        )["Attributes"]["ApproximateNumberOfMessages"]
        if visible == "1" and time.monotonic() - replayed_at > _HIDE_S + 1:
            break
        assert time.monotonic() < deadline, (
            f"the message never became visible again; ApproximateNumberOfMessages={visible!r}"
        )
        time.sleep(1)

    got = _refusal(receive)
    want = (
        "InvalidParameterValue",
        f"Value {attempt} for parameter receiveRequestDeduplicationId is invalid. "
        "Reason: receiveRequestDeduplicationId is invalid.",
    )
    assert got == want, f"the retry after the visibility timeout answered {got!r}, expected {want!r}"

    fresh = _one(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5,
                                     ReceiveRequestAttemptId=ctx.unique_name("attempt-"),
                                     MessageSystemAttributeNames=["ApproximateReceiveCount"]),
                 "a receive under a new attempt id")
    assert fresh["MessageId"] == first["MessageId"], (
        f"the new attempt got {fresh['Body']!r}, not the message whose visibility lapsed"
    )
    assert fresh["ReceiptHandle"] not in (handle, replay["ReceiptHandle"]), (
        "the fresh receive reused an expired receipt handle"
    )
    count = int(fresh["Attributes"]["ApproximateReceiveCount"])
    assert count >= 2, f"the fresh receive carried receive count {count}, expected a redelivery"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=fresh["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
