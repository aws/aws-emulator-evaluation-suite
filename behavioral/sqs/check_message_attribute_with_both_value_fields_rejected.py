"""message-attribute-with-both-value-fields-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-attribute-with-both-value-fields-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_NAME = "payload"


def _single_value_message(attr_name: str) -> str:
    return f"Message (user) attribute '{attr_name}' must have a single value."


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _collect(sqs, url, expected: set[str], budget_s: float) -> dict[str, dict]:
    """Attributes by body, each message deleted once read, until every expected body arrived and
    the queue counts read 0."""
    seen: dict[str, dict] = {}
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, MessageAttributeNames=["All"]
        ).get("Messages", []):
            seen[m["Body"]] = m.get("MessageAttributes") or {}
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if expected <= set(seen):
            counts = sqs.get_queue_attributes(
                QueueUrl=url,
                AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
            )["Attributes"]
            if set(counts.values()) == {"0"}:
                return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s the queue had yielded {sorted(seen)!r}; expected {sorted(expected)!r} "
                "and empty counts"
            )
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A String, Number or Binary attribute that sets both StringValue and BinaryValue is refused as
    not single-valued; in a batch only that entry fails. Each type with its one field is accepted
    and read back with the DataType and value sent.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-message-metadata.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-twofield-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "60"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{name}"), f"queue URL has an unexpected form: {url!r}"

    run_id = uuid.uuid4().hex[:8]
    want_err = ("InvalidParameterValue", _single_value_message(_NAME))
    doubled = {
        "string": {"DataType": "String", "StringValue": "alpha", "BinaryValue": b"\x00\x01"},
        "number": {"DataType": "Number", "StringValue": "42", "BinaryValue": b"\x2a"},
        "binary": {"DataType": "Binary", "StringValue": "alpha", "BinaryValue": b"\x00\x01"},
    }
    for label, attr in doubled.items():
        got = _refusal(
            lambda label=label, attr=attr: sqs.send_message(
                QueueUrl=url, MessageBody=f"doubled-{label}-{run_id}", MessageAttributes={_NAME: attr}
            )
        )
        assert got == want_err, (
            f"SendMessage with a {label} attribute carrying both value fields answered {got!r}, "
            f"expected {want_err!r}"
        )

    # The legal neighbours: each logical type with only the field it uses.
    single = {
        f"single-string-{run_id}": {"DataType": "String", "StringValue": "alpha"},
        f"single-number-{run_id}": {"DataType": "Number", "StringValue": "42"},
        f"single-binary-{run_id}": {"DataType": "Binary", "BinaryValue": b"\x00\x01"},
    }
    for body, attr in single.items():
        sqs.send_message(QueueUrl=url, MessageBody=body, MessageAttributes={_NAME: attr})

    batch = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "clean", "MessageBody": f"batch-clean-{run_id}",
             "MessageAttributes": {_NAME: single[f"single-number-{run_id}"]}},
            {"Id": "doubled", "MessageBody": f"batch-doubled-{run_id}",
             "MessageAttributes": {_NAME: doubled["number"]}},
        ],
    )
    ok_ids = [e["Id"] for e in batch.get("Successful", [])]
    failed = [(e["Id"], e.get("SenderFault"), e["Code"], e["Message"]) for e in batch.get("Failed", [])]
    assert ok_ids == ["clean"], f"batch Successful ids were {ok_ids!r}, expected ['clean']"
    assert failed == [("doubled", True, *want_err)], (
        f"batch Failed entries were {failed!r}, expected [('doubled', True, *{want_err!r})]"
    )

    want = set(single) | {f"batch-clean-{run_id}"}
    left = ctx.time_left()
    left = 300.0 if left is None else left
    seen = _collect(sqs, url, want, budget_s=max(20.0, min(120.0, left - 60)))
    assert set(seen) == want, (
        f"the queue held {sorted(seen)!r}; only the accepted messages {sorted(want)!r} may be enqueued"
    )
    for body, attr in single.items():
        back = seen[body].get(_NAME, {})
        back_view = {k: (bytes(v) if k == "BinaryValue" else v) for k, v in back.items()
                     if k in ("DataType", "StringValue", "BinaryValue")}
        assert back_view == attr, f"{body}: attribute read back as {back_view!r}, sent {attr!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
