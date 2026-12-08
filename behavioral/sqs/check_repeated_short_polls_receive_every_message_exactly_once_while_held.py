"""repeated-short-polls-receive-every-message-exactly-once-while-held."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-short-polls-receive-every-message-exactly-once-while-held"
GROUP = "data-plane"
SERVICES = ["sqs"]

_COUNT = 15
_BUDGET_S = 60


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the failure is a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard queue holding fewer than 1,000 messages, repeated short polls return every
    sent message exactly once while the receives keep it hidden.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-shortsweep-"),
        Attributes={"ReceiveMessageWaitTimeSeconds": "0", "VisibilityTimeout": "300"},
        tags={"sim2real": "short-poll-sweep"},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    token = uuid.uuid4().hex[:10]
    sent: dict[str, str] = {}
    for start in range(0, _COUNT, 10):
        entries = [{"Id": f"m{i}", "MessageBody": f"item-{i:02d}-{token}"}
                   for i in range(start, min(start + 10, _COUNT))]
        resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)
        assert not resp.get("Failed"), f"a valid batch entry failed: {resp.get('Failed')!r}"
        for e in resp["Successful"]:
            sent[e["MessageId"]] = f"item-{int(e['Id'][1:]):02d}-{token}"
    assert len(sent) == _COUNT, f"expected {_COUNT} distinct MessageIds, got {len(sent)}"

    received: list = []
    deadline = time.monotonic() + _BUDGET_S
    while len({m["MessageId"] for m in received}) < _COUNT:
        if time.monotonic() > deadline:
            missing = sorted(set(sent.values()) - {m["Body"] for m in received})
            raise AssertionError(
                f"short polls over {_BUDGET_S}s returned {len(received)} message(s); "
                f"never saw {missing!r}")
        received.extend(sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                            WaitTimeSeconds=0).get("Messages", []))
        time.sleep(1)

    ids = [m["MessageId"] for m in received]
    repeats = sorted({i for i in ids if ids.count(i) > 1})
    assert repeats == [], (
        f"a message hidden by a 300 s visibility timeout came back {len(repeats)} time(s) early")
    assert set(ids) == set(sent), (
        f"short polls returned {len(set(ids) - set(sent))} message id(s) that were never sent")
    for m in received:
        assert m["Body"] == sent[m["MessageId"]], (
            f"message body {m['Body']!r} does not match what was sent, {sent[m['MessageId']]!r}")

    more = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=0).get("Messages", [])
    assert more == [], f"every message is in flight, yet a short poll returned {len(more)}"

    for start in range(0, len(received), 10):
        chunk = received[start:start + 10]
        resp = sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": f"d{n}", "ReceiptHandle": m["ReceiptHandle"]} for n, m in enumerate(chunk)])
        assert not resp.get("Failed"), f"deleting a held message failed: {resp.get('Failed')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
