"""purge-queue-succeeds-again-once-its-60-second-cooldown-elapses."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "purge-queue-succeeds-again-once-its-60-second-cooldown-elapses"
GROUP = "overly-permissive"
SERVICES = ["sqs"]

PURGE_IN_PROGRESS = "AWS.SimpleQueueService.PurgeQueueInProgress"
PURGE_COOLDOWN_S = 60.0


# timing:real-time — cooldown: 60 s https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_PurgeQueue.html
@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """The PurgeQueueInProgress rejection is a temporary cooldown, not a permanent block: once 60
    seconds have elapsed since the first purge, the identical PurgeQueue call succeeds again and
    does drain the queue."""
    sqs = ctx.client("sqs")
    queue_name = ctx.unique_name("sim2real-sqs-purgeinprog-")
    url = sqs.create_queue(QueueName=queue_name)["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=url))

    sqs.send_message(QueueUrl=url, MessageBody="to-be-purged")
    _poll_until(
        lambda: int(
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])[
                "Attributes"
            ]["ApproximateNumberOfMessages"]
        ),
        lambda n: n >= 1,
        timeout_s=15.0,
    )

    purge_start = time.monotonic()
    sqs.purge_queue(QueueUrl=url)  # first purge: positive control -- succeeds

    # Real AWS returns the wire error code prefixed with the service namespace:
    # "AWS.SimpleQueueService.PurgeQueueInProgress". A message sent during the first
    # purge's window may or may not be deleted by that purge, so no message is graded here.
    code, message = _expect_rejected(lambda: sqs.purge_queue(QueueUrl=url))
    assert code == PURGE_IN_PROGRESS, f"expected {PURGE_IN_PROGRESS}, got {code!r}"
    assert message == f"Only one PurgeQueue operation on {queue_name} is allowed every 60 seconds.", (
        f"unexpected message: {message!r}"
    )

    # restore: once the cooldown from the FIRST purge has fully elapsed, the identical
    # call must succeed again -- the rejection is time-bound, never a permanent block.
    cooldown_deadline = purge_start + PURGE_COOLDOWN_S
    while time.monotonic() < cooldown_deadline:
        time.sleep(min(5.0, cooldown_deadline - time.monotonic()))

    sqs.send_message(QueueUrl=url, MessageBody="purged-by-the-restored-call")
    _poll_until(
        lambda: int(
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])[
                "Attributes"
            ]["ApproximateNumberOfMessages"]
        ),
        lambda n: n >= 1,
        timeout_s=15.0,
    )

    try:
        sqs.purge_queue(QueueUrl=url)
    except ClientError as exc:
        raise AssertionError(
            f"expected the identical PurgeQueue call to succeed once the "
            f"{PURGE_COOLDOWN_S:.0f}s cooldown elapsed, "
            f"got {exc.response.get('Error', {}).get('Code')!r}"
        ) from exc

    # effect present: the message queued right before the restored purge must now be
    # gone -- a target that accepts the call but silently no-ops must not pass.
    _poll_until_empty(sqs, url, timeout_s=30.0)


def _expect_rejected(fn):
    """Call fn(); return the ClientError (Code, Message). An unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as e:
        error = e.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


def _poll_until_empty(sqs, url, timeout_s=30.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        messages = resp.get("Messages", [])
        if not messages:
            return
        for msg in messages:
            sqs.change_message_visibility(
                QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"], VisibilityTimeout=0
            )
    raise AssertionError(f"queue still returned messages {timeout_s}s after the restored purge")


def _poll_until(probe, predicate, *, timeout_s=30.0, interval_s=1.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
