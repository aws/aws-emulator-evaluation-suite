"""trace-header-with-a-list-or-second-value-field-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trace-header-with-a-list-or-second-value-field-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LIST_CODE = "AWS.SimpleQueueService.UnsupportedOperation"
_LIST_ON_SEND = "Message attribute list values in SendMessage operation are not supported."
_TWO_FIELDS = (
    "InvalidParameterValue",
    "Message system attribute 'AWSTraceHeader' must have a single value.",
)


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


def _trace_headers(sqs, url, expected: set[str], budget_s: float) -> dict[str, str | None]:
    """AWSTraceHeader by body, each message deleted once read, until every expected body arrived
    and the queue counts read 0."""
    seen: dict[str, str | None] = {}
    deadline = time.monotonic() + budget_s
    while True:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
            MessageSystemAttributeNames=["AWSTraceHeader"],
        ).get("Messages", []):
            seen[m["Body"]] = (m.get("Attributes") or {}).get("AWSTraceHeader")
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
    """An AWSTraceHeader system attribute with StringListValues is refused as unsupported, and one
    with a BinaryValue beside its StringValue as not single-valued (only that batch entry fails);
    the header with its StringValue alone is accepted and read back as sent.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_MessageSystemAttributeValue.html
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-tracehdr-")
    url = sqs.create_queue(
        QueueName=name, Attributes={"VisibilityTimeout": "60"}, tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{name}"), f"queue URL has an unexpected form: {url!r}"

    run_id = uuid.uuid4().hex[:8]
    # An X-Ray header of the documented form: a root with an epoch and 96-bit id, a parent, a flag.
    header = f"Root=1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]};Parent={uuid.uuid4().hex[:16]};Sampled=1"
    listed = {"DataType": "String", "StringListValues": [header]}
    doubled = {"DataType": "String", "StringValue": header, "BinaryValue": b"\x01"}
    single = {"DataType": "String", "StringValue": header}

    got = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody=f"listed-{run_id}", MessageSystemAttributes={"AWSTraceHeader": listed}
    ))
    assert got == (_LIST_CODE, _LIST_ON_SEND), (
        f"a list-valued AWSTraceHeader answered {got!r}, expected {(_LIST_CODE, _LIST_ON_SEND)!r}"
    )
    got = _refusal(lambda: sqs.send_message(
        QueueUrl=url, MessageBody=f"doubled-{run_id}", MessageSystemAttributes={"AWSTraceHeader": doubled}
    ))
    assert got == _TWO_FIELDS, f"an AWSTraceHeader with two value fields answered {got!r}, expected {_TWO_FIELDS!r}"

    # The legal neighbour, singly and beside the two-field entry in one batch.
    sqs.send_message(
        QueueUrl=url, MessageBody=f"single-{run_id}", MessageSystemAttributes={"AWSTraceHeader": single}
    )
    batch = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "single", "MessageBody": f"batch-single-{run_id}",
             "MessageSystemAttributes": {"AWSTraceHeader": single}},
            {"Id": "doubled", "MessageBody": f"batch-doubled-{run_id}",
             "MessageSystemAttributes": {"AWSTraceHeader": doubled}},
        ],
    )
    ok_ids = [e["Id"] for e in batch.get("Successful", [])]
    failed = [(e["Id"], e.get("SenderFault"), e["Code"], e["Message"]) for e in batch.get("Failed", [])]
    assert ok_ids == ["single"], f"batch Successful ids were {ok_ids!r}, expected ['single']"
    assert failed == [("doubled", True, *_TWO_FIELDS)], (
        f"batch Failed entries were {failed!r}, expected [('doubled', True, *{_TWO_FIELDS!r})]"
    )

    want = {f"single-{run_id}", f"batch-single-{run_id}"}
    left = ctx.time_left()
    left = 300.0 if left is None else left
    seen = _trace_headers(sqs, url, want, budget_s=max(20.0, min(120.0, left - 60)))
    assert set(seen) == want, (
        f"the queue held {sorted(seen)!r}; only the accepted messages {sorted(want)!r} may be enqueued"
    )
    for body in sorted(want):
        assert seen[body] == header, f"{body}: AWSTraceHeader read back as {seen[body]!r}, sent {header!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
