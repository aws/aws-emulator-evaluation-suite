"""fifo-queue-attribute-in-upper-case-creates-an-ordered-fifo-queue."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-attribute-in-upper-case-creates-an-ordered-fifo-queue"
GROUP = "fifo"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_NEEDS_GROUP = ("MissingParameter", "The request must contain the parameter MessageGroupId.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drain_in_order(sqs, url, want, budget_s):
    """Receive and delete until ``want`` messages arrived, keeping arrival order."""
    got: list[dict] = []
    seen: set[str] = set()
    deadline = time.monotonic() + budget_s
    while len(got) < want and time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=60,
            MessageSystemAttributeNames=["MessageGroupId", "SequenceNumber"],
        ).get("Messages", [])
        for m in batch:
            if m["MessageId"] not in seen:
                seen.add(m["MessageId"])
                got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateQueue reads FifoQueue=TRUE as true: the queue reports FifoQueue true, refuses a send
    without MessageGroupId, and hands a group's messages back in send order.
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_CreateQueue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-fqupper-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "TRUE"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert re.fullmatch(rf"https://[^/]+/{ctx.account}/{re.escape(name)}", url), (
        f"CreateQueue returned QueueUrl {url!r}, not the account and queue name path"
    )

    resolved = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert resolved == url, f"GetQueueUrl gave {resolved!r}, CreateQueue gave {url!r}"
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert attrs.get("FifoQueue") == "true", f"FifoQueue reads back as {attrs.get('FifoQueue')!r}"
    assert attrs.get("ContentBasedDeduplication") == "false", (
        f"ContentBasedDeduplication reads back as {attrs.get('ContentBasedDeduplication')!r}"
    )

    got = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="no-group", MessageDeduplicationId="d-none"))
    assert got == _NEEDS_GROUP, f"a send without MessageGroupId gave {got!r}"

    bodies = [f"ordered-{i}" for i in range(4)]
    sent_seq = []
    for i, body in enumerate(bodies):
        r = sqs.send_message(QueueUrl=url, MessageBody=body, MessageGroupId="g1",
                             MessageDeduplicationId=f"d-{i}")
        assert r.get("SequenceNumber", "").isdigit(), f"send {i} returned {r.get('SequenceNumber')!r}"
        sent_seq.append(int(r["SequenceNumber"]))
    assert sent_seq == sorted(set(sent_seq)), f"send sequence numbers were {sent_seq!r}"

    left = ctx.time_left()
    received = _drain_in_order(sqs, url, len(bodies), 60.0 if left is None else max(5.0, min(60.0, left - 30)))
    assert [m["Body"] for m in received] == bodies, (
        f"the group came back as {[m['Body'] for m in received]!r}, sent {bodies!r}"
    )
    groups = {m["Attributes"].get("MessageGroupId") for m in received}
    assert groups == {"g1"}, f"received messages carried MessageGroupId {groups!r}"
    assert [int(m["Attributes"]["SequenceNumber"]) for m in received] == sent_seq, (
        f"received sequence numbers {[m['Attributes'].get('SequenceNumber') for m in received]!r} "
        f"differ from the sent ones {sent_seq!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
