"""send-message-batch-entry-with-an-incomplete-attribute-fails-alone-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-entry-with-an-incomplete-attribute-fails-alone-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _collect(ctx, sqs, url, wanted: set[str]) -> set[str]:
    """Bodies received (deleting each) until every one of ``wanted`` has arrived and two long
    polls in a row then find the queue empty, so nothing enqueued beside them goes unseen."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 20.0)))
    seen: set[str] = set()
    empty_polls = 0
    while not wanted <= seen or empty_polls < 2:
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the queue was not drained before the deadline; missing {sorted(wanted - seen)!r}, "
                f"received {sorted(seen)!r}"
            )
        page = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120
        ).get("Messages", [])
        empty_polls = 0 if page else empty_polls + 1
        for m in page:
            seen.add(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A SendMessageBatch entry whose attribute lacks a type, a value or a name fails in Failed
    with its own sender-fault message while its well-formed siblings are enqueued; the same
    entries with the missing part supplied are all accepted and delivered.
    """
    # The SDK requires DataType locally; turning that off lets the request reach SQS.
    sqs = ctx.client("sqs", config=Config(parameter_validation=False))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-batchattr-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))

    key = "size"
    broken = {
        "untyped": {key: {"StringValue": "7"}},
        "valueless": {key: {"DataType": "Number"}},
        "nameless": {"": {"DataType": "Number", "StringValue": "7"}},
    }
    fixed = {k: {key: {"DataType": "Number", "StringValue": "7"}} for k in broken}
    want_failed = {
        ("untyped", "InvalidParameterValue", True,
         f"Message (user) attribute '{key}' must contain a non-empty attribute type."),
        ("valueless", "InvalidParameterValue", True,
         f"Message (user) attribute '{key}' must contain a non-empty value of type 'Number'."),
        ("nameless", "InvalidParameterValue", True,
         "The request must contain non-empty message (user) attribute names."),
    }
    good = {"plain-a": None, "typed-b": {key: {"DataType": "Number", "StringValue": "3"}}}

    entries = []
    for ident, attrs in {**good, **broken}.items():
        entry = {"Id": ident, "MessageBody": f"first-{ident}"}
        if attrs is not None:
            entry["MessageAttributes"] = attrs
        entries.append(entry)
    first = sqs.send_message_batch(QueueUrl=url, Entries=entries)
    failed = {(f["Id"], f["Code"], f["SenderFault"], f["Message"]) for f in first.get("Failed", [])}
    assert failed == want_failed, f"Failed entries were {sorted(failed)!r}, expected {sorted(want_failed)!r}"
    ok_ids = {s["Id"] for s in first.get("Successful", [])}
    assert ok_ids == set(good), f"Successful ids were {sorted(ok_ids)!r}, expected {sorted(good)!r}"

    first_bodies = _collect(ctx, sqs, url, {f"first-{i}" for i in good})
    leaked = sorted(b for b in first_bodies if b[len("first-"):] in broken)
    assert leaked == [], f"failed entries were enqueued: {leaked!r}"

    retry = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": ident, "MessageBody": f"second-{ident}", "MessageAttributes": attrs}
        for ident, attrs in fixed.items()
    ])
    assert retry.get("Failed", []) == [], f"the completed entries still failed: {retry.get('Failed')!r}"
    retried = {s["Id"] for s in retry.get("Successful", [])}
    assert retried == set(fixed), f"Successful ids were {sorted(retried)!r}, expected {sorted(fixed)!r}"
    _collect(ctx, sqs, url, {f"second-{i}" for i in fixed})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
