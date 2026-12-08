"""repeated-short-polls-hand-out-every-message-exactly-once."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-short-polls-hand-out-every-message-exactly-once"
GROUP = "short-polling"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_COUNT = 15


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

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
    """Repeated short polls of a small standard queue hand out every message, none twice while it
    is in flight and never more than requested per call.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-short-and-long-polling.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-short-drain-"),
        Attributes={"VisibilityTimeout": "600", "ReceiveMessageWaitTimeSeconds": "0"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sent: dict[str, str] = {}
    for start in (0, 10):
        entries = [{"Id": f"m{i}", "MessageBody": f"parcel {i:02d}"}
                   for i in range(start, min(start + 10, _COUNT))]
        resp = sqs.send_message_batch(QueueUrl=url, Entries=entries)
        assert resp.get("Failed", []) == [], f"send batch failed {resp.get('Failed')!r}"
        bodies = {e["Id"]: e["MessageBody"] for e in entries}
        for ok in resp["Successful"]:
            sent[ok["MessageId"]] = bodies[ok["Id"]]
    assert len(sent) == _COUNT, f"{len(sent)} distinct MessageIds for {_COUNT} sends"

    received: dict[str, str] = {}
    handles: list[str] = []
    repeats: list[str] = []
    oversized: list[int] = []
    for _ in range(40):
        if len(received) == _COUNT:
            break
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=4, WaitTimeSeconds=0
        ).get("Messages", [])
        if len(batch) > 4:
            oversized.append(len(batch))
        for msg in batch:
            if msg["MessageId"] in received:
                repeats.append(msg["MessageId"])
            received[msg["MessageId"]] = msg["Body"]
            handles.append(msg["ReceiptHandle"])
        if not batch:
            time.sleep(1)

    assert oversized == [], f"short polls asking for 4 returned batches of {oversized!r}"
    assert repeats == [], f"{len(repeats)} message(s) were handed out twice while in flight"
    assert received == sent, (
        f"repeated short polls handed out {len(received)} of {_COUNT} messages; missing bodies "
        f"{sorted(set(sent.values()) - set(received.values()))!r}, unexpected "
        f"{sorted(set(received.values()) - set(sent.values()))!r}"
    )

    extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    assert extra.get("Messages", []) == [], (
        f"with every message in flight a long poll still returned "
        f"{[m['Body'] for m in extra.get('Messages', [])]!r}"
    )

    for start in range(0, len(handles), 10):
        chunk = handles[start:start + 10]
        resp = sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": f"d{i}", "ReceiptHandle": h} for i, h in enumerate(chunk)])
        assert resp.get("Failed", []) == [], f"delete batch failed {resp.get('Failed')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
