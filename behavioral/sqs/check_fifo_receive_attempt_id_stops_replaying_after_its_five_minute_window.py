"""fifo-receive-attempt-id-stops-replaying-after-its-five-minute-window."""
from __future__ import annotations

import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-attempt-id-stops-replaying-after-its-five-minute-window"
GROUP = "receive-attempt"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_WINDOW_S = 300
_LATE_S = 270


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


def _message_id(value, what: str) -> str:
    """A MessageId as documented: a non-empty string of at most 100 characters."""
    assert isinstance(value, str) and 0 < len(value) <= 100, f"{what} had MessageId {value!r}"
    return value


def _one(resp: dict, what: str) -> dict:
    msgs = resp.get("Messages", [])
    assert len(msgs) == 1, f"{what} returned {len(msgs)} message(s): {msgs!r}"
    return msgs[0]


# timing:real-time — ttl: 300 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A FIFO ReceiveRequestAttemptId replays its receive for 5 minutes only: after that the same
    id makes a new receive, which skips the still-locked group and hands out the next group's head.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-attwin-") + ".fifo"
    # The visibility timeout outlasts the window, so the first group stays locked throughout.
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true",
                    "VisibilityTimeout": "900"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert urlparse(url).path == f"/{ctx.account}/{name}", f"CreateQueue answered the URL {url!r}"

    sent_ids = {}
    for body, group in (("group-a-head", "group-a"), ("group-b-head", "group-b")):
        sent = sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId=group)
        sent_ids[body] = _message_id(sent.get("MessageId"), f"the SendMessage of {body!r}")

    attempt = ctx.unique_name("attempt-")

    def receive():
        return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1,
                                   ReceiveRequestAttemptId=attempt,
                                   MessageSystemAttributeNames=["ApproximateReceiveCount"])

    first = _one(receive(), "the first receive")
    started = time.monotonic()
    handle = first["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, f"receipt handle was {handle!r}"
    assert first["Body"] in ("group-a-head", "group-b-head"), f"first receive got {first['Body']!r}"
    first_id = _message_id(first.get("MessageId"), "the first receive")
    assert first_id == sent_ids[first["Body"]], (
        f"the first receive of {first['Body']!r} did not carry the id SendMessage returned"
    )
    other = "group-b-head" if first["Body"] == "group-a-head" else "group-a-head"

    replay = _one(receive(), "the retry inside the window")
    assert replay["MessageId"] == first["MessageId"], (
        "the retry inside the window did not replay the original receive"
    )

    # Late in the window the same attempt id still replays the first receive.
    time.sleep(max(0.0, _LATE_S - (time.monotonic() - started)))
    late = _one(receive(), "the retry late in the window")
    assert time.monotonic() - started < _WINDOW_S, "the late retry was sent after the window"
    assert late["MessageId"] == first["MessageId"], (
        f"the retry late in the window returned {late['Body']!r}, not a replay of the first receive"
    )

    time.sleep(max(0.0, _WINDOW_S - (time.monotonic() - started)))
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(10.0, min(180.0, left - 60)))
    while True:
        later = _one(receive(), "the retry after the window")
        if later["MessageId"] != first["MessageId"]:
            break
        assert time.monotonic() < deadline, (
            f"the attempt id still replayed {first['Body']!r} {time.monotonic() - started:.0f} s "
            "after the first receive"
        )
        time.sleep(2)

    assert later["Body"] == other, f"the new receive under the old id got {later['Body']!r}"
    later_id = _message_id(later.get("MessageId"), "the new receive after the window")
    assert later_id == sent_ids[other], (
        f"the new receive of {other!r} did not carry the id SendMessage returned"
    )
    assert later["Attributes"]["ApproximateReceiveCount"] == "1", (
        f"the other group's head carried {later['Attributes']!r}, expected its first receive"
    )

    again = _one(receive(), "the retry of the new receive")
    assert again["MessageId"] == later["MessageId"], (
        f"the retry right after the new receive returned {again['Body']!r}, not its replay"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
