"""trace-header-value-outside-the-xml-character-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-header-value-outside-the-xml-character-set-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PERMITTED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"
_TRACE = "Root=1-6a1b2c3d-0f1e2d3c4b5a69788796a5b4;Parent=a1b2c3d4e5f60718;Sampled=0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> dict:
    """The Error dict ``fn`` raises; a call that is accepted raises naming what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"the send was expected to be refused, but it was accepted: {result!r}")


def _drain(sqs, url: str, want: int) -> list[dict]:
    """Receive and delete until ``want`` messages arrived and one more poll comes back empty."""
    got: list[dict] = []
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["AWSTraceHeader"],
        ).get("Messages", [])
        if not batch and len(got) >= want:
            return got
        for m in batch:
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    raise AssertionError(f"the queue did not settle in 40 s; received {len(got)} of {want}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An AWSTraceHeader system attribute holding a code point outside the XML character set is
    refused with InvalidParameterValue naming the character and enqueues nothing; the same header
    without it is delivered back as the message's AWSTraceHeader.
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-tracechar-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sqs.send_message(
        QueueUrl=url, MessageBody="trace-kept",
        MessageSystemAttributes={"AWSTraceHeader": {"DataType": "String", "StringValue": _TRACE}},
    )
    err = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody="trace-refused",
        MessageSystemAttributes={
            "AWSTraceHeader": {"DataType": "String", "StringValue": _TRACE + "\x00"}
        },
    ))
    want = (
        "Message system attribute 'AWSTraceHeader' value contains invalid binary character "
        f"'#x0'. You must use only the following supported characters: {_PERMITTED}."
    )
    got = (err.get("Code"), err.get("Message"))
    assert got == ("InvalidParameterValue", want), (
        f"expected {('InvalidParameterValue', want)!r}, got {got!r}"
    )

    delivered = _drain(sqs, url, 1)
    bodies = [m["Body"] for m in delivered]
    assert bodies == ["trace-kept"], f"only the valid-header message belongs here; got {bodies!r}"
    header = delivered[0].get("Attributes", {}).get("AWSTraceHeader")
    assert header == _TRACE, f"the delivered AWSTraceHeader was {header!r}, sent {_TRACE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
