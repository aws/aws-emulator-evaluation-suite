"""custom-type-label-outside-the-xml-character-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-type-label-outside-the-xml-character-set-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PERMITTED = "#x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]"
# Legal neighbours of the refused code points, each in a custom label of its own base type.
_KEPT = {
    "s": ("String.tab\there", "plain"),
    "n": ("Number.top\U0010ffff", "42"),
    "e": ("String.\ud7ff\ue000\ufffd", "edges"),
}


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
            MessageAttributeNames=["All"],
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
    """A custom data type label holding a code point outside the XML character set is refused
    and enqueues nothing, while labels built from the set's edge characters are delivered with
    the DataType exactly as sent.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-typelabel-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _GONE))

    sqs.send_message(
        QueueUrl=url, MessageBody="labels-kept",
        MessageAttributes={
            name: ({"DataType": dt, "StringValue": v})
            for name, (dt, v) in _KEPT.items()
        },
    )

    for ch, shown in (("\x01", "#x1"), ("\uffff", "#xFFFF")):
        dtype = f"String.bad{ch}label"
        err = _refusal(lambda dtype=dtype: sqs.send_message(
            QueueUrl=url, MessageBody=f"refused-{shown}",
            MessageAttributes={"kind": {"DataType": dtype, "StringValue": "v"}},
        ))
        want = (
            f"Message (user) attribute 'kind' type contains invalid binary character "
            f"'{shown}'. You must use only the following sets of supported characters: "
            f"{_PERMITTED}."
        )
        got = (err.get("Code"), err.get("Message"))
        assert got == ("InvalidParameterValue", want), (
            f"a custom label holding {shown}: expected {('InvalidParameterValue', want)!r}, "
            f"got {got!r}"
        )

    delivered = _drain(sqs, url, 1)
    bodies = [m["Body"] for m in delivered]
    assert bodies == ["labels-kept"], (
        f"only the message with legal labels belongs in the queue; received bodies {bodies!r}"
    )
    attrs = delivered[0].get("MessageAttributes", {})
    seen = {k: (a.get("DataType"), a.get("StringValue")) for k, a in attrs.items()}
    assert seen == _KEPT, f"the custom labels did not round-trip exactly: {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
