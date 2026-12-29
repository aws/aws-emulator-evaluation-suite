"""long-poll-in-progress-receives-a-message-released-by-a-zero-visibility-change."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "long-poll-in-progress-receives-a-message-released-by-a-zero-visibility-change"
GROUP = "visibility"
SERVICES = ["sqs"]

_TAGS = {"sim2real": CHECK}
_GONE = "AWS.SimpleQueueService.NonExistentQueue"
# Far longer than the long poll, so only the visibility change can hand the message back in time.
_HIDDEN_S = 600
_WAIT_S = 20


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _url_ok(ctx, url, name: str) -> str:
    """``url`` when it is the queue URL AWS documents for ``name`` in this account; raise otherwise."""
    assert isinstance(url, str) and re.fullmatch(
        rf"https?://[^/\s]+/{ctx.account}/{re.escape(name)}", url), (
        f"the queue URL for {name!r} has an unexpected form {url!r}")
    return url


def _id_ok(mid) -> str:
    """``mid`` when it is a MessageId: a non-empty token of at most 100 characters."""
    assert isinstance(mid, str) and re.fullmatch(r"[0-9A-Za-z-]{1,100}", mid), (
        f"unexpected MessageId {mid!r}")
    return mid


def _handle_ok(handle) -> str:
    """``handle`` when it is a receipt handle: a non-empty string of at most 1,024 characters."""
    assert isinstance(handle, str) and 0 < len(handle) <= 1024 and not handle.isspace(), (
        f"unexpected receipt handle of length {len(handle) if isinstance(handle, str) else None}")
    return handle


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A long poll already waiting on a queue whose only message is in flight returns that message
    once another caller sets its visibility to 0, as a second delivery with a new receipt handle,
    long before the message's own visibility timeout would have ended.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    poller = ctx.client("sqs", config=Config(read_timeout=_WAIT_S + 40, retries={"max_attempts": 1}))
    name = ctx.unique_name("sim2real-behav-lpcmv-")
    url = sqs.create_queue(QueueName=name, Attributes={"VisibilityTimeout": str(_HIDDEN_S)},
                           tags=_TAGS)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    _url_ok(ctx, url, name)

    body = f"released-early:{name}"
    sent_id = _id_ok(sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"])

    first = []
    for _ in range(5):
        first = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5,
                                    MessageSystemAttributeNames=["ApproximateReceiveCount"]
                                    ).get("Messages", [])
        if first:
            break
    assert [m["MessageId"] for m in first] == [sent_id], f"the first receive returned {first!r}"
    held = first[0]
    _handle_ok(held["ReceiptHandle"])

    def _long_poll():
        return poller.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=_WAIT_S,
            MessageSystemAttributeNames=["ApproximateReceiveCount"],
        ).get("Messages", [])

    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(_long_poll)
        # fixed-wait: lets the long poll reach the service before the release is sent.
        time.sleep(3.0)
        sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=held["ReceiptHandle"],
                                      VisibilityTimeout=0)
        got = waiting.result(timeout=_WAIT_S + 45)

    assert [m["MessageId"] for m in got] == [sent_id], (
        f"the waiting long poll returned {[m['MessageId'] for m in got]!r}, expected the released "
        f"message within its {_WAIT_S}s wait"
    )
    again = got[0]
    _handle_ok(again["ReceiptHandle"])
    assert again["Body"] == body, f"the released message came back as {again['Body']!r}"
    assert again["ReceiptHandle"] != held["ReceiptHandle"], (
        "the second delivery reused the first delivery's receipt handle"
    )
    assert int(again["Attributes"]["ApproximateReceiveCount"]) >= 2, (
        f"the second delivery reports ApproximateReceiveCount "
        f"{again['Attributes']['ApproximateReceiveCount']!r}, expected at least 2"
    )
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
