"""send-message-system-attribute-name-in-wrong-case-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-system-attribute-name-in-wrong-case-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_WRONG_CASE = "awstraceheader"


def _rejection(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the send was expected to be refused, but it returned {got!r}")


def _delete_queue(sqs, url):
    """DeleteQueue that treats only a queue already gone as done."""
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


def _first_message(sqs, url, budget_s=60.0):
    """Long-poll the queue until one message arrives; return it with its system attributes."""
    stop = time.monotonic() + budget_s
    while True:
        got = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=10,
            MessageSystemAttributeNames=["AWSTraceHeader"],
        ).get("Messages", [])
        if got:
            return got[0]
        if time.monotonic() > stop:
            raise AssertionError(f"no message arrived within {budget_s:.0f}s")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """System attribute names are case-sensitive: 'awstraceheader' is refused by SendMessage and
    enqueues nothing, while the same header under 'AWSTraceHeader' is delivered with it.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-sysattr-case-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(lambda u=url: _delete_queue(sqs, u))

    header = f"Root=1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]};Parent={uuid.uuid4().hex[:16]};Sampled=1"
    group = {"MessageGroupId": "orders"}

    got = _rejection(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="sim2real-wrong-case", MessageDeduplicationId="wrong-case",
        MessageSystemAttributes={_WRONG_CASE: {"DataType": "String", "StringValue": header}},
        **group,
    ))
    assert got == ("InvalidParameterValue", f"Message system attribute name '{_WRONG_CASE}' is invalid."), (
        f"SendMessage with system attribute {_WRONG_CASE!r} was answered with {got!r}"
    )

    sqs.send_message(
        QueueUrl=url, MessageBody="sim2real-right-case", MessageDeduplicationId="right-case",
        MessageSystemAttributes={"AWSTraceHeader": {"DataType": "String", "StringValue": header}},
        **group,
    )

    # One message group: the first message delivered is the first one the queue accepted.
    first = _first_message(sqs, url)
    assert first["Body"] == "sim2real-right-case", (
        f"the first message in the group is {first['Body']!r}; the refused send was enqueued"
    )
    carried = first.get("Attributes", {}).get("AWSTraceHeader")
    assert carried == header, f"the delivered message carries AWSTraceHeader {carried!r}, not {header!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=first["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
