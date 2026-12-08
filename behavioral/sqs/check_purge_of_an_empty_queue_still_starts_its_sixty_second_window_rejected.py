"""purge-of-an-empty-queue-still-starts-its-sixty-second-window-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "purge-of-an-empty-queue-still-starts-its-sixty-second-window-rejected"
GROUP = "purge"
SERVICES = ["sqs"]

_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"
_IN_PROGRESS = "AWS.SimpleQueueService.PurgeQueueInProgress"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(Code, Message) of the error ``fn`` raises. An unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _counts(sqs, url):
    """(visible, in flight) as the queue's approximate counters report them."""
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return attrs["ApproximateNumberOfMessages"], attrs["ApproximateNumberOfMessagesNotVisible"]


def _poll_counts(sqs, url, want, *, budget_s: float):
    """Read the counters until they equal ``want``; raise quoting the last read otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _counts(sqs, url)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"queue counters (visible, in flight) stayed {got!r}, expected {want!r}")
        time.sleep(2)


def _new_queue(ctx, sqs, prefix):
    name = ctx.unique_name(prefix)
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NOT_FOUND))
    return url


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Purging an empty queue still opens that queue's 60-second purge window, whatever its size:
    a second purge of it is refused, while another queue's purge in the same window succeeds.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
    """
    sqs = ctx.client("sqs")
    empty_url = _new_queue(ctx, sqs, "sim2real-sqs-purgeempty-")
    twin_url = _new_queue(ctx, sqs, "sim2real-sqs-purgetwin-")

    # The twin holds one visible and one in-flight message for its own purge to remove.
    for body in ("kept-visible", "held-in-flight"):
        sqs.send_message(QueueUrl=twin_url, MessageBody=body)
    _poll_counts(sqs, twin_url, ("2", "0"), budget_s=60.0)
    held = sqs.receive_message(
        QueueUrl=twin_url, MaxNumberOfMessages=1, WaitTimeSeconds=20, VisibilityTimeout=600
    ).get("Messages", [])
    assert len(held) == 1, f"the twin's long poll returned {len(held)} messages, expected 1"
    _poll_counts(sqs, twin_url, ("1", "1"), budget_s=60.0)

    assert _counts(sqs, empty_url) == ("0", "0"), (
        f"the queue to purge was expected empty, its counters read {_counts(sqs, empty_url)!r}"
    )
    sqs.purge_queue(QueueUrl=empty_url)

    # Legal neighbour: a queue with no purge in its own window is purged at once.
    sqs.purge_queue(QueueUrl=twin_url)

    code, message = _refusal(lambda: sqs.purge_queue(QueueUrl=empty_url))
    assert code == _IN_PROGRESS, f"a second purge of the purged empty queue answered {code!r}: {message!r}"
    # The message names the queue between these two fixed parts.
    assert message.startswith("Only one PurgeQueue operation on ") and message.endswith(
        " is allowed every 60 seconds."
    ), f"a second purge of the purged empty queue answered {code!r} with message {message!r}"

    # The twin's purge removed its visible and its in-flight message within the documented minute.
    _poll_counts(sqs, twin_url, ("0", "0"), budget_s=90.0)
    after = sqs.receive_message(QueueUrl=twin_url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", []
    )
    assert after == [], f"the purged twin still delivered {[m['Body'] for m in after]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
