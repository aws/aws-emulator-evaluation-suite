"""woken-long-poll-returns-at-most-its-maximum-and-leaves-the-rest."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "woken-long-poll-returns-at-most-its-maximum-and-leaves-the-rest"
GROUP = "polling"
SERVICES = ["sqs"]

_MAX = 2
_SENT = [f"arrival-{i}" for i in range(5)]


def _drop_queue(sqs, url: str):
    def run_undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return run_undo


def _cap(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 15.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A long poll still waiting on an empty queue after a short poll there has answered empty
    answers once a batch arrives, with at least one and never more than its MaxNumberOfMessages,
    and every other message of the batch stays receivable.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-lpmax-"),
        Attributes={"VisibilityTimeout": "600"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_drop_queue(sqs, url))

    poller = ctx.client("sqs")
    dispatched = threading.Event()
    poller.meta.events.register("before-send.sqs.ReceiveMessage", lambda **_: dispatched.set())

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(
            poller.receive_message, QueueUrl=url, MaxNumberOfMessages=_MAX, WaitTimeSeconds=20
        )
        assert dispatched.wait(timeout=_cap(ctx, 15)), "the long poll was never sent"
        # A short poll after the long poll is on the wire: the queue is still empty, and the long
        # poll has not answered, so the batch below arrives while it waits.
        control = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=_MAX)
        waiting = not pending.done()
        sent = sqs.send_message_batch(
            QueueUrl=url,
            Entries=[{"Id": str(i), "MessageBody": b} for i, b in enumerate(_SENT)],
        )
        assert not sent.get("Failed") and len(sent.get("Successful", [])) == len(_SENT), (
            f"batch send: Successful={len(sent.get('Successful', []))} Failed={sent.get('Failed')!r}"
        )
        woken = pending.result(timeout=_cap(ctx, 40)).get("Messages", [])

    assert not control.get("Messages"), (
        f"a short poll before any send returned messages: {control.get('Messages')!r}"
    )
    assert waiting, (
        "a WaitTimeSeconds=20 long poll on an empty queue had already answered before any send"
    )
    first = [m["Body"] for m in woken]
    assert 1 <= len(first) <= _MAX, (
        f"the long poll with MaxNumberOfMessages={_MAX} returned {len(first)} message(s): {first!r}"
    )
    assert set(first) <= set(_SENT), f"the long poll returned unknown bodies {first!r}"

    rest: set[str] = set()
    want_rest = set(_SENT) - set(first)
    deadline = time.monotonic() + _cap(ctx, 60)
    while not want_rest <= rest:
        page = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=_MAX, WaitTimeSeconds=5
        ).get("Messages", [])
        assert len(page) <= _MAX, f"a receive capped at {_MAX} returned {len(page)} messages"
        rest |= {m["Body"] for m in page}
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after the long poll took {sorted(first)!r}, the rest were not all receivable; "
                f"got {sorted(rest)!r}, expected {sorted(want_rest)!r}"
            )
    assert set(first) | rest == set(_SENT), (
        f"received {sorted(set(first) | rest)!r} in all, expected {sorted(_SENT)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
