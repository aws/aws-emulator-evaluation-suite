"""fair-queue-lone-noisy-tenant-backlog-drains-fully-while-in-flight."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fair-queue-lone-noisy-tenant-backlog-drains-fully-while-in-flight"
GROUP = "fair-queues"
SERVICES = ["sqs"]

_NOISY = "tenant-noisy"
_QUIET = "tenant-quiet"
_BACKLOG = 20


def _remaining(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to the runner's time left less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


def _drop_queue(sqs, url: str):
    def run_undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return run_undo


def _counts(sqs, url: str) -> tuple[int, int]:
    attrs = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return (
        int(attrs["ApproximateNumberOfMessages"]),
        int(attrs["ApproximateNumberOfMessagesNotVisible"]),
    )


def _settle(ctx, sqs, url: str, want: tuple[int, int], when: str) -> None:
    """Poll the (visible, in-flight) counters until they read ``want``; raise naming the last read."""
    deadline = time.monotonic() + _remaining(ctx, 90)
    while True:
        got = _counts(sqs, url)
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{when}: (visible, in flight) stayed {got!r}, expected {want!r}")
        time.sleep(2)


def _take(ctx, sqs, url: str, want: int) -> dict[str, dict]:
    """Receive without deleting until ``want`` distinct bodies are held in flight."""
    held: dict[str, dict] = {}
    deadline = time.monotonic() + _remaining(ctx, 90)
    while len(held) < want and time.monotonic() < deadline:
        for m in sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=5,
            VisibilityTimeout=600,
            MessageSystemAttributeNames=["MessageGroupId"],
        ).get("Messages", []):
            held[m["Body"]] = m.get("Attributes", {})
    return held


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue, one tenant holding every message in flight is still served its whole
    backlog while no other tenant has a message waiting, and a quiet tenant's later message is
    delivered beside that in-flight backlog.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-fair-queues.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fairq-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    backlog = [f"noisy-{i:02d}" for i in range(_BACKLOG)]
    for start in range(0, _BACKLOG, 10):
        sent = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[
                {"Id": str(i), "MessageBody": backlog[i], "MessageGroupId": _NOISY}
                for i in range(start, start + 10)
            ],
        )
        assert not sent.get("Failed") and len(sent.get("Successful", [])) == 10, (
            f"batch from entry {start}: Successful={len(sent.get('Successful', []))} "
            f"Failed={sent.get('Failed')!r}"
        )
    _settle(ctx, sqs, url, (_BACKLOG, 0), "after sending the noisy backlog")

    held = _take(ctx, sqs, url, _BACKLOG)
    assert sorted(held) == backlog, (
        f"with only the noisy tenant queued, every one of its {_BACKLOG} messages must be "
        f"receivable while the rest stay in flight; held {len(held)}: {sorted(held)!r}"
    )
    groups = {held[b].get("MessageGroupId") for b in held}
    assert groups == {_NOISY}, f"held messages carried MessageGroupId values {groups!r}"
    _settle(ctx, sqs, url, (0, _BACKLOG), "with the whole noisy backlog in flight")

    sqs.send_message(QueueUrl=url, MessageBody="quiet-00", MessageGroupId=_QUIET)
    quiet = _take(ctx, sqs, url, 1)
    assert list(quiet) == ["quiet-00"], (
        f"the quiet tenant's message must be delivered while the noisy backlog stays in flight; "
        f"received {sorted(quiet)!r}"
    )
    assert quiet["quiet-00"].get("MessageGroupId") == _QUIET, (
        f"quiet message surfaced MessageGroupId {quiet['quiet-00'].get('MessageGroupId')!r}"
    )
    _settle(ctx, sqs, url, (0, _BACKLOG + 1), "with the quiet message also in flight")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
