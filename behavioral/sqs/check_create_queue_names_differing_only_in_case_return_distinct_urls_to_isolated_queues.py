"""create-queue-names-differing-only-in-case-return-distinct-urls-to-isolated-queues."""
from __future__ import annotations

import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-queue-names-differing-only-in-case-return-distinct-urls-to-isolated-queues"
GROUP = "queue-identity"
SERVICES = ["sqs"]

_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_NO_QUEUE_MESSAGE = "The specified queue does not exist."


def _drop_queue(sqs, url):
    """Delete the queue; an already-missing queue counts as deleted."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _NO_QUEUE:
            raise


def _bodies(sqs, url, want, budget_s=60):
    """Receive and delete until ``want`` has arrived; return every body seen on the queue."""
    seen = []
    deadline = time.monotonic() + budget_s
    while want not in seen:
        assert time.monotonic() < deadline, f"{want!r} never arrived; the queue gave {seen!r}"
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=5).get("Messages", []):
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


def _hold_empty(sqs, url, hold_s):
    """Receive for ``hold_s`` seconds, then wait for the counters; the queue must stay empty."""
    late = []
    end = time.monotonic() + hold_s
    while time.monotonic() < end:
        late += [m["Body"] for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get("Messages", [])]
    assert late == [], f"the drained queue delivered {late!r} afterwards"
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    settle = time.monotonic() + 90
    while True:
        counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        if set(counts.values()) == {"0"}:
            return
        assert time.monotonic() < settle, f"the drained queue still reports {counts!r} after 90s"
        time.sleep(2)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {got!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Queue names are case-sensitive: two names differing only in case get two QueueUrls, each
    carrying only its own messages, and deleting one leaves the other serving.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ReceiveMessage.html
    """
    sqs = ctx.client("sqs")
    base = ctx.unique_name("sim2real-casepair-")
    lower, upper = f"{base}-qa", f"{base}-QA"

    lo_url = sqs.create_queue(QueueName=lower, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=lo_url: _drop_queue(sqs, u))
    up_url = sqs.create_queue(QueueName=upper, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda u=up_url: _drop_queue(sqs, u))

    assert lo_url != up_url, "CreateQueue returned one QueueUrl for two names differing in case"
    lo_tail = urlparse(lo_url).path.rstrip("/").rsplit("/", 1)[-1]
    up_tail = urlparse(up_url).path.rstrip("/").rsplit("/", 1)[-1]
    assert (lo_tail, up_tail) == (lower, upper), (
        f"the QueueUrls end in {(lo_tail, up_tail)!r}, not the names as created"
    )
    assert sqs.get_queue_url(QueueName=lower)["QueueUrl"] == lo_url, "GetQueueUrl(lower) differs"
    assert sqs.get_queue_url(QueueName=upper)["QueueUrl"] == up_url, "GetQueueUrl(upper) differs"

    arns = [
        sqs.get_queue_attributes(QueueUrl=u, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        for u in (lo_url, up_url)
    ]
    assert [a.rsplit(":", 1)[-1] for a in arns] == [lower, upper], (
        f"the QueueArns end in {[a.rsplit(':', 1)[-1] for a in arns]!r}, not the two names"
    )

    start = time.monotonic()
    sqs.send_message(QueueUrl=lo_url, MessageBody="for-lower")
    sqs.send_message(QueueUrl=up_url, MessageBody="for-upper")
    lo_seen = _bodies(sqs, lo_url, "for-lower")
    up_seen = _bodies(sqs, up_url, "for-upper")
    latency = time.monotonic() - start
    assert lo_seen == ["for-lower"], f"the lower-case queue delivered {lo_seen!r}"
    assert up_seen == ["for-upper"], f"the upper-case queue delivered {up_seen!r}"
    # Each queue's own message arrived within ``latency``; hold three times that (at least 10 s)
    # so a message routed to the other name would have surfaced too.
    hold_s = max(10.0, 3 * latency)
    _hold_empty(sqs, lo_url, hold_s)
    _hold_empty(sqs, up_url, hold_s)

    sqs.delete_queue(QueueUrl=up_url)
    deadline = time.monotonic() + 90
    while True:
        try:
            sqs.get_queue_url(QueueName=upper)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _NO_QUEUE:
                break
            raise
        assert time.monotonic() < deadline, f"GetQueueUrl({upper!r}) still resolves 90s after delete"
        time.sleep(2)
    got = _refusal(lambda: sqs.get_queue_url(QueueName=upper))
    assert got == (_NO_QUEUE, _NO_QUEUE_MESSAGE), f"GetQueueUrl of the deleted name gave {got!r}"
    # A deleted queue may accept sends for up to 60 s; poll until SendMessage is refused.
    deadline, pause = time.monotonic() + 90, 1.0
    while True:
        try:
            sqs.send_message(QueueUrl=up_url, MessageBody="to-deleted")
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        assert time.monotonic() < deadline, "SendMessage to the deleted queue still succeeds after 90s"
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert got == (_NO_QUEUE, _NO_QUEUE_MESSAGE), f"SendMessage to the deleted queue gave {got!r}"

    assert sqs.get_queue_url(QueueName=lower)["QueueUrl"] == lo_url, (
        "deleting the upper-case queue changed the lower-case queue's URL"
    )
    sqs.send_message(QueueUrl=lo_url, MessageBody="after-delete")
    after = _bodies(sqs, lo_url, "after-delete")
    assert after == ["after-delete"], f"the surviving queue delivered {after!r} after the delete"
    _hold_empty(sqs, lo_url, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
