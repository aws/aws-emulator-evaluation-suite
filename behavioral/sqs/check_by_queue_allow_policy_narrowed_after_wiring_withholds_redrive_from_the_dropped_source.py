"""by-queue-allow-policy-narrowed-after-wiring-withholds-redrive-from-the-dropped-source."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "by-queue-allow-policy-narrowed-after-wiring-withholds-redrive-from-the-dropped-source"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PAST_COUNT_RECEIVES = 4
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_ABSENCE_READS = 3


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


def _make(ctx, sqs, name: str) -> tuple[str, str]:
    """A tagged queue with its delete registered; its URL and shape-checked ARN."""
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert isinstance(url, str) and url.rstrip("/").endswith("/" + name), (
        f"CreateQueue answered {url!r}, which does not end in {name!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn {arn!r} is not arn:<partition>:sqs:{ctx.region}:<this account>:{name}"
    )
    return url, arn


def _send(sqs, url: str, body: str, taken: set) -> str:
    """Send ``body`` and return its MessageId, checked as a UUID no earlier send returned."""
    mid = sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
    assert isinstance(mid, str) and re.fullmatch(_UUID, mid) and mid not in taken, (
        f"SendMessage returned MessageId {mid!r}, expected a UUID distinct from the run's earlier ones"
    )
    taken.add(mid)
    return mid


def _allow(sqs, dlq_url: str, sources: list) -> None:
    """Set the DLQ's byQueue allow policy to ``sources`` and read it back."""
    doc = {"redrivePermission": "byQueue", "sourceQueueArns": sources}
    sqs.set_queue_attributes(QueueUrl=dlq_url, Attributes={"RedriveAllowPolicy": json.dumps(doc)})
    raw = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["RedriveAllowPolicy"])["Attributes"]
    back = json.loads(raw["RedriveAllowPolicy"])
    assert back["redrivePermission"] == "byQueue" and sorted(back["sourceQueueArns"]) == sorted(sources), (
        f"RedriveAllowPolicy reads back {back!r}, expected byQueue over {len(sources)} source(s)"
    )


def _peek(sqs, url: str) -> list:
    """One single-message long poll that leaves what it returns visible."""
    return sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, VisibilityTimeout=0, WaitTimeSeconds=2,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])


def _budget(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the runner has less time left, keeping a margin for cleanup."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap_s, left - 60.0))


def _survives(sqs, src_url: str, message_id: str) -> bool:
    """Receive ``message_id`` past maxReceiveCount 1; False once it stops coming back (redriven)."""
    counts = []
    for _ in range(_PAST_COUNT_RECEIVES):
        got = _peek(sqs, src_url)
        if not got:
            return False
        assert got[0]["MessageId"] == message_id, f"the source returned an unexpected {got[0]['Body']!r}"
        counts.append(int(got[0]["Attributes"]["ApproximateReceiveCount"]))
    assert counts == sorted(counts) and counts[-1] >= _PAST_COUNT_RECEIVES, (
        f"the dropped source's message reported receive counts {counts!r}, expected a rising run "
        f"reaching at least {_PAST_COUNT_RECEIVES}, well past maxReceiveCount 1"
    )
    return True


def _drain_into_dlq(ctx, sqs, src_url: str, message_id: str) -> None:
    """Receive the source until ``message_id`` stops coming back, as it does once it is redriven."""
    deadline = time.monotonic() + _budget(ctx, 120)
    while True:
        got = _peek(sqs, src_url)
        if not got:
            return
        assert got[0]["MessageId"] == message_id, f"the source returned an unexpected {got[0]['Body']!r}"
        assert time.monotonic() < deadline, (
            f"{got[0]['Body']!r} was still delivered from its source well past maxReceiveCount 1"
        )
        time.sleep(1)


def _dlq_ids(ctx, sqs, dlq_url: str, want: set, extra_reads: int = 0) -> set:
    """Peek the DLQ until every id in ``want`` has shown, then ``extra_reads`` more; every id seen."""
    seen: set = set()
    deadline = time.monotonic() + _budget(ctx, 60)
    while not want <= seen:
        seen |= _dlq_read(sqs, dlq_url)
        assert want <= seen or time.monotonic() < deadline, (
            f"the DLQ showed {len(want & seen)} of the {len(want)} redriven message(s)"
        )
    for _ in range(extra_reads):
        seen |= _dlq_read(sqs, dlq_url)
    return seen


def _dlq_read(sqs, dlq_url: str) -> set:
    """One long poll of the DLQ that leaves what it returns visible; the MessageIds returned."""
    return {m["MessageId"] for m in sqs.receive_message(
        QueueUrl=dlq_url, MaxNumberOfMessages=10, VisibilityTimeout=0, WaitTimeSeconds=2,
    ).get("Messages", [])}


@tags("axis:negative-delivery", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Narrowing a DLQ's byQueue RedriveAllowPolicy after a source is wired stops that source's
    over-count messages from moving, while a still-listed source keeps dead-lettering; relisting it
    lets the withheld message move.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-rap-narrow-")
    dlq_url, dlq_arn = _make(ctx, sqs, stem + "-dl")
    kept_url, kept_arn = _make(ctx, sqs, stem + "-kept")
    dropped_url, dropped_arn = _make(ctx, sqs, stem + "-dropped")

    _allow(sqs, dlq_url, [kept_arn, dropped_arn])
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 1})
    for url in (kept_url, dropped_url):
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"RedrivePolicy": redrive})

    _allow(sqs, dlq_url, [kept_arn])
    # The narrowing can take up to 60 s to apply: a message sent before then may still move, so a
    # fresh one is sent until one stays in the dropped source past its count.
    taken: set = set()
    moved_early: set = set()
    deadline = time.monotonic() + _budget(ctx, 150)
    while True:
        dropped_id = _send(sqs, dropped_url, "from-the-dropped-source", taken)
        if _survives(sqs, dropped_url, dropped_id):
            break
        moved_early.add(dropped_id)
        assert time.monotonic() < deadline, (
            "every message from the source dropped from the DLQ's allow policy still moved to the DLQ"
        )
        time.sleep(2)

    kept_id = _send(sqs, kept_url, "from-the-listed-source", taken)
    _drain_into_dlq(ctx, sqs, kept_url, kept_id)
    seen = _dlq_ids(ctx, sqs, dlq_url, {kept_id}, extra_reads=_ABSENCE_READS)
    assert dropped_id not in seen, "the DLQ took the dropped source's message despite its allow policy"
    held = _peek(sqs, dropped_url)
    assert [m["MessageId"] for m in held] == [dropped_id], (
        f"the dropped source returned {[m['Body'] for m in held]!r}; its over-count message should "
        "still be there while the DLQ no longer lists the source"
    )

    _allow(sqs, dlq_url, [kept_arn, dropped_arn])
    _drain_into_dlq(ctx, sqs, dropped_url, dropped_id)
    want = {kept_id, dropped_id} | moved_early
    final = _dlq_ids(ctx, sqs, dlq_url, want, extra_reads=1)
    assert final == want, (
        f"the DLQ holds {len(final - want)} message(s) neither source sent, beside the {len(want)} redriven"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
