"""fifo-receive-request-attempt-id-is-scoped-to-its-own-queue."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-receive-request-attempt-id-is-scoped-to-its-own-queue"
GROUP = "fifo"
SERVICES = ["sqs"]

_TAGS = {"sim2real": CHECK}
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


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


def _take(sqs, url, attempt: str):
    """(MessageId, Body, ReceiptHandle) of each message one receive under ``attempt`` returns."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                               ReceiveRequestAttemptId=attempt).get("Messages", [])
    return [(_id_ok(m["MessageId"]), m["Body"], _handle_ok(m["ReceiptHandle"])) for m in msgs]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """One ReceiveRequestAttemptId used on two FIFO queues is two attempts: each queue hands out its
    own message, and a retry on either queue replays that queue's own batch, not the other's.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-behav-attscope-")
    attrs = {"FifoQueue": "true", "VisibilityTimeout": "300"}
    urls = {}
    for side in ("east", "west"):
        qname = f"{stem}-{side}.fifo"
        url = sqs.create_queue(QueueName=qname, Attributes=attrs, tags=_TAGS)["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
        _url_ok(ctx, url, qname)
        urls[side] = url

    sent = {}
    for side, url in urls.items():
        body = f"{side}-only:{stem}"
        mid = sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="g",
                               MessageDeduplicationId=f"{side}-1")["MessageId"]
        sent[side] = (_id_ok(mid), body)
    assert sent["east"][0] != sent["west"][0], "the two queues answered one MessageId"

    attempt = f"shared-attempt-{stem[-12:]}"
    first = {side: _take(sqs, url, attempt) for side, url in urls.items()}
    for side, got in first.items():
        assert [(m, b) for m, b, _ in got] == [sent[side]], (
            f"receiving {side} under the shared attempt id returned "
            f"{[(m, b) for m, b, _ in got]!r}, expected only {sent[side]!r}"
        )

    latest = {}
    for side, url in reversed(list(urls.items())):
        retry = _take(sqs, url, attempt)
        assert [(m, b) for m, b, _ in retry] == [sent[side]], (
            f"retrying the attempt on {side} returned {[(m, b) for m, b, _ in retry]!r}, "
            f"expected that queue's first batch {[sent[side]]!r} replayed"
        )
        latest[side] = retry[0][2]

    for side, url in urls.items():
        sqs.delete_message(QueueUrl=url, ReceiptHandle=latest[side])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
