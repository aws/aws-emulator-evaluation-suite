"""message-attribute-type-with-surrounding-whitespace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-attribute-type-with-surrounding-whitespace-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_QUEUE_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_PADDED = [" String", "String ", " Number", "Number "]


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: swallow only ``not_found`` codes, re-raise every other failure."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as (code, message); raises if it is accepted."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a padded type was accepted: {out!r}")


def _until_usable(sqs, url: str) -> None:
    """A new queue may answer as nonexistent for a moment; read it until it is served (bounded)."""
    for attempt in range(8):
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue" or attempt == 7:
                raise
        time.sleep(min(2.0, 0.25 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessage does not trim a message attribute type: a leading or trailing space on String or
    Number is refused as an unsupported type and nothing is enqueued; the bare type is accepted.
    The control goes last in one FIFO message group, so its arrival bounds the refused sends.
    """
    sqs = ctx.client("sqs")
    queue = ctx.unique_name("sim2real-behav-dtpad-")[:70] + ".fifo"
    url = sqs.create_queue(
        QueueName=queue, Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _QUEUE_GONE))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{queue}"), f"queue URL {url!r} lacks its name"
    _until_usable(sqs, url)

    for padded in _PADDED:
        attr = "Tag" if padded.strip() == "String" else "Count"
        got = _rejection(lambda p=padded, a=attr: sqs.send_message(
            QueueUrl=url, MessageBody=f"padded[{p}]", MessageGroupId="g",
            MessageAttributes={a: {"DataType": p, "StringValue": "1"}},
        ))
        want = (
            "InvalidParameterValue",
            f"The type of message (user) attribute '{attr}' is invalid. You must use only the "
            f"following supported type prefixes: Binary, Number, String.",
        )
        assert got == want, f"DataType {padded!r}: expected {want!r}, got {got!r}"

    control = sqs.send_message(
        QueueUrl=url, MessageBody="bare", MessageGroupId="g",
        MessageAttributes={"Tag": {"DataType": "String", "StringValue": "1"},
                           "Count": {"DataType": "Number", "StringValue": "1"}},
    )
    assert len(control["MessageId"]) == 36, f"control send returned no message id: {control!r}"

    left = ctx.time_left()
    budget = max(5.0, min(60.0, (600.0 if left is None else left) - 20.0))
    deadline = time.monotonic() + budget
    bodies: dict[str, dict] = {}
    while "bare" not in bodies:
        assert time.monotonic() < deadline, f"the control message never arrived; got {sorted(bodies)!r}"
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=120,
            MessageAttributeNames=["All"],
        ).get("Messages", []):
            bodies[msg["Body"]] = msg.get("MessageAttributes", {})
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])

    # One group delivers in send order: a padded send that was enqueued would precede the control.
    assert set(bodies) == {"bare"}, f"refused sends were delivered ahead of the control: {sorted(bodies)!r}"
    types = {k: v["DataType"] for k, v in bodies["bare"].items()}
    assert types == {"Tag": "String", "Count": "Number"}, f"control attribute types read back {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
