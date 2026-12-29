"""lowered-max-receive-count-dead-letters-an-overcounted-message-on-its-next-receive."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lowered-max-receive-count-dead-letters-an-overcounted-message-on-its-next-receive"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LOOSE_COUNT = 1000
_TIGHT_COUNT = 3
_PRIOR_RECEIVES = 4
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _queue(ctx, sqs, name: str, attributes: dict) -> tuple[str, str]:
    """Create a tagged queue, register its delete, and return its URL and shape-checked ARN."""
    url = sqs.create_queue(QueueName=name, Attributes=attributes, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert isinstance(url, str) and url.rstrip("/").endswith("/" + name), (
        f"CreateQueue returned URL {url!r}, which does not end in the queue name {name!r}"
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn), (
        f"QueueArn {arn!r} is not arn:<partition>:sqs:{ctx.region}:<this account>:{name}"
    )
    return url, arn


def _one(sqs, url: str, visibility: int, wait: int = 2) -> list:
    """One single-message long poll, with the receive count attribute requested."""
    return sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=1, VisibilityTimeout=visibility, WaitTimeSeconds=wait,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])


def _budget(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the runner has less time left, keeping a margin for cleanup."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(cap_s, left - 60.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Lowering a live queue's maxReceiveCount below a message's receive count dead-letters it on
    its next receive, keeping its MessageId, while a message still under the new count is delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-mrc-lower-")
    dlq_url, dlq_arn = _queue(ctx, sqs, stem + "-dl", {})
    loose = {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": _LOOSE_COUNT}
    src_url, _ = _queue(ctx, sqs, stem + "-src", {"RedrivePolicy": json.dumps(loose)})

    # The under-count message is received once and held, so the receives below never touch it.
    under_id = sqs.send_message(QueueUrl=src_url, MessageBody="under-the-new-count")["MessageId"]
    assert isinstance(under_id, str) and re.fullmatch(_UUID, under_id), (
        f"SendMessage returned MessageId {under_id!r}, which is not a UUID"
    )
    held = _one(sqs, src_url, 600, wait=10)
    assert [m["MessageId"] for m in held] == [under_id], (
        f"the first receive returned {[m['Body'] for m in held]!r}, expected only 'under-the-new-count'"
    )
    under_handle = held[0]["ReceiptHandle"]
    assert isinstance(under_handle, str) and under_handle, (
        f"ReceiveMessage returned ReceiptHandle {under_handle!r}, expected a non-empty string"
    )

    over_id = sqs.send_message(QueueUrl=src_url, MessageBody="over-the-new-count")["MessageId"]
    assert isinstance(over_id, str) and re.fullmatch(_UUID, over_id) and over_id != under_id, (
        f"SendMessage returned MessageId {over_id!r}, expected a UUID distinct from the first message's"
    )
    counts = []
    deadline = time.monotonic() + _budget(ctx, 60)
    while len(counts) < _PRIOR_RECEIVES:
        got = _one(sqs, src_url, 0)
        if got:
            assert got[0]["MessageId"] == over_id, (
                f"a receive returned {got[0]['Body']!r} while only 'over-the-new-count' was visible"
            )
            counts.append(int(got[0]["Attributes"]["ApproximateReceiveCount"]))
        assert time.monotonic() < deadline, f"only {len(counts)} receives of the message came back"
    assert counts == sorted(counts) and counts[-1] > _TIGHT_COUNT, (
        f"successive receives reported counts {counts!r}, expected a rising run past {_TIGHT_COUNT} "
        f"while maxReceiveCount was {_LOOSE_COUNT}"
    )

    tight = {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": _TIGHT_COUNT}
    sqs.set_queue_attributes(QueueUrl=src_url, Attributes={"RedrivePolicy": json.dumps(tight)})
    stored = json.loads(
        sqs.get_queue_attributes(QueueUrl=src_url, AttributeNames=["RedrivePolicy"])["Attributes"]["RedrivePolicy"]
    )
    assert stored == tight, f"RedrivePolicy reads back {stored!r}, expected {tight!r}"

    # The new count can take up to 60 s to apply; until then the message keeps coming back.
    moved = False
    deadline = time.monotonic() + _budget(ctx, 120)
    while not moved:
        got = _one(sqs, src_url, 0)
        if got:
            assert got[0]["MessageId"] == over_id, (
                f"the source returned {got[0]['Body']!r}, expected only 'over-the-new-count'"
            )
            assert time.monotonic() < deadline, (
                f"'over-the-new-count' was still delivered from the source at receive count "
                f"{got[0]['Attributes']['ApproximateReceiveCount']} after maxReceiveCount fell to {_TIGHT_COUNT}"
            )
            time.sleep(2)
        else:
            moved = True

    dead = []
    deadline = time.monotonic() + _budget(ctx, 60)
    while not dead:
        dead = _one(sqs, dlq_url, 0)
        assert dead or time.monotonic() < deadline, "the over-count message never reached the DLQ"
    assert dead[0]["MessageId"] == over_id and dead[0]["Body"] == "over-the-new-count", (
        f"the DLQ holds {dead[0]['Body']!r}, expected 'over-the-new-count' under its original MessageId"
    )

    sqs.change_message_visibility(QueueUrl=src_url, ReceiptHandle=under_handle, VisibilityTimeout=0)
    again = []
    deadline = time.monotonic() + _budget(ctx, 60)
    while not again:
        again = _one(sqs, src_url, 300)
        assert again or time.monotonic() < deadline, "the under-count message never came back to the source"
    assert again[0]["MessageId"] == under_id, (
        f"the source returned {again[0]['Body']!r}, expected 'under-the-new-count'"
    )
    second = again[0]["Attributes"]["ApproximateReceiveCount"]
    assert 2 <= int(second) <= _TIGHT_COUNT, (
        f"the under-count message's second receive reports count {second!r}, expected 2 up to "
        f"maxReceiveCount {_TIGHT_COUNT}"
    )
    sqs.delete_message(QueueUrl=src_url, ReceiptHandle=again[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
