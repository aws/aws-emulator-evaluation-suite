"""message-attribute-data-type-prefix-is-case-sensitive-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-attribute-data-type-prefix-is-case-sensitive-rejected"
GROUP = "message-attributes"
SERVICES = ["sqs"]

_NOT_FOUND = "AWS.SimpleQueueService.NonExistentQueue"
_ATTR = "Kind"
# Each wrongly cased type, paired with the correctly cased type and the value field it takes.
_CASES = [
    ("string", "String", "StringValue", "alpha"),
    ("STRING", "String", "StringValue", "beta"),
    ("number", "Number", "StringValue", "42"),
    ("NUMBER", "Number", "StringValue", "7"),
    ("binary", "Binary", "BinaryValue", b"\x00\x01"),
    ("bINARY", "Binary", "BinaryValue", b"\xff"),
]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the send to be refused, but it was accepted: {answer!r}")


def _wait_s(ctx, cap_s: float) -> float:
    """A wait capped by the runner's remaining time, never below a few seconds."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    return max(5.0, min(cap_s, left - 20.0))


def _drain_until(sqs, url: str, bodies: set[str], timeout_s: float) -> dict[str, dict]:
    """Receive and delete until every body in ``bodies`` arrived; body -> its message attributes."""
    seen: dict[str, dict] = {}
    deadline = time.monotonic() + timeout_s
    while not bodies <= set(seen):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"bodies {sorted(bodies - set(seen))!r} never arrived in {timeout_s:.0f}s; "
                f"received {sorted(seen)!r}"
            )
        for msg in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageAttributeNames=["All"], VisibilityTimeout=120,
        ).get("Messages", []):
            seen[msg["Body"]] = msg.get("MessageAttributes", {})
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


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
    """A message attribute type prefix matches String, Number and Binary case-sensitively: each
    wrongly cased prefix is refused and enqueues nothing, while the correctly cased type is stored.
    Every refused send precedes the last accepted one in one FIFO message group, bounding its absence.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-dtcase-")[:70] + ".fifo"
    url = sqs.create_queue(
        QueueName=name, Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _NOT_FOUND))
    assert url.rstrip("/").endswith(f"/{ctx.account}/{name}"), f"queue URL has an unexpected form: {url!r}"
    _until_usable(sqs, url)

    want = (
        f"The type of message (user) attribute '{_ATTR}' is invalid. You must use only the "
        f"following supported type prefixes: Binary, Number, String."
    )
    accepted: dict[str, dict] = {}
    for wrong, right, field, value in _CASES:
        got = _refusal(lambda w=wrong, f=field, v=value: sqs.send_message(
            QueueUrl=url, MessageBody=f"refused-{w}", MessageGroupId="g",
            MessageAttributes={_ATTR: {"DataType": w, f: v}},
        ))
        assert got == ("InvalidParameterValue", want), (
            f"DataType {wrong!r}: expected ('InvalidParameterValue', {want!r}), got {got!r}"
        )
        body = f"accepted-{wrong}"
        sqs.send_message(
            QueueUrl=url, MessageBody=body, MessageGroupId="g", MessageAttributes={_ATTR: {"DataType": right, field: value}}
        )
        accepted[body] = {"DataType": right, field: value}

    seen = _drain_until(sqs, url, set(accepted), _wait_s(ctx, 60.0))
    # One group delivers in send order: a refused send that was stored would precede the last twin.
    refused_seen = sorted(b for b in seen if b.startswith("refused-"))
    assert refused_seen == [], f"refused sends were enqueued anyway: {refused_seen!r}"
    for body, sent in accepted.items():
        back = seen[body].get(_ATTR, {})
        back = {k: v for k, v in back.items() if k in ("DataType", "StringValue", "BinaryValue")}
        assert back == sent, f"{body}: attribute read back as {back!r}, sent {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
