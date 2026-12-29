"""visibility-release-of-a-purged-message-is-accepted-and-delivers-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "visibility-release-of-a-purged-message-is-accepted-and-delivers-nothing"
GROUP = "purge"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_HOLD_S = 600
_PURGE_S = 60


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless the delete succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": str(_HOLD_S)}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.endswith(f"/{ctx.account}/{name}"), "a queue URL does not end with the account and name"
    return url


def _take(sqs, url, body: str) -> str:
    """Send ``body``, receive it and return its receipt handle while it is in flight."""
    sqs.send_message(QueueUrl=url, MessageBody=body)
    got: list = []
    for _ in range(3):  # a long poll may rarely answer empty while the message is there
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10).get(
            "Messages", []
        )
        if got:
            break
    assert [m["Body"] for m in got] == [body], f"receiving {body!r} gave {[m['Body'] for m in got]!r}"
    handle = got[0]["ReceiptHandle"]
    assert isinstance(handle, str) and 0 < len(handle) <= 1024, (
        f"the receipt handle is {type(handle).__name__} of length {len(handle)}"
    )
    return handle


def _bodies(sqs, url, wait_s: int) -> list:
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s)
    return [m["Body"] for m in got.get("Messages", [])]


# timing:real-time — cooldown: 60 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """After PurgeQueue removes an in-flight message, ChangeMessageVisibility 0 with its handle is
    accepted yet delivers nothing, while the same release on an unpurged twin redelivers at once.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
    """
    sqs = ctx.client("sqs")
    purged = _queue(ctx, sqs, "sim2real-purgehandle-")
    twin = _queue(ctx, sqs, "sim2real-handletwin-")

    gone_body = "in flight when the queue is purged"
    twin_body = "in flight on the twin queue"
    purged_handle = _take(sqs, purged, gone_body)
    twin_handle = _take(sqs, twin, twin_body)

    sqs.purge_queue(QueueUrl=purged)
    # The purge removes messages over up to 60 seconds; the handle is used once it has finished.
    time.sleep(_PURGE_S)

    start = time.monotonic()
    sqs.change_message_visibility(QueueUrl=twin, ReceiptHandle=twin_handle, VisibilityTimeout=0)
    returned: list = []
    for _ in range(3):
        returned = _bodies(sqs, twin, 10)
        if returned:
            break
    latency = time.monotonic() - start
    assert set(returned) == {twin_body}, f"the twin's released message came back as {returned!r}"

    answer = sqs.change_message_visibility(
        QueueUrl=purged, ReceiptHandle=purged_handle, VisibilityTimeout=0
    )
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"ChangeMessageVisibility with the purged message's handle answered HTTP {status}"

    # Held over a window derived from the twin's release-to-receive latency.
    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    seen: list = []
    while time.monotonic() < deadline:
        seen.extend(_bodies(sqs, purged, 5))
    assert seen == [], f"the release of a purged message delivered {seen!r} within {window:.0f}s"

    fresh = "sent after the purge finished"
    sqs.send_message(QueueUrl=purged, MessageBody=fresh)
    after: list = []
    deadline = time.monotonic() + 60.0
    while not after and time.monotonic() < deadline:
        after = _bodies(sqs, purged, 10)
    assert set(after) == {fresh}, f"the purged queue delivered {after!r} instead of only {fresh!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
