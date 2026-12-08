"""change-message-visibility-on-a-deleted-messages-handle-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-message-visibility-on-a-deleted-messages-handle-rejected"
GROUP = "visibility"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_LABEL = {"sim2real": "sqs-visibility-after-delete"}
_DELETED = "consumed-and-deleted"
_HELD = "consumed-and-held"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the visibility change was accepted, expected a refusal: {answer!r}")


def _take(sqs, url: str, wanted: set[str], budget_s: float) -> dict[str, str]:
    """Receive until every body in ``wanted`` arrived: body -> receipt handle of every arrival."""
    handles: dict[str, str] = {}
    deadline = time.monotonic() + budget_s
    while not wanted <= set(handles):
        if time.monotonic() > deadline:
            raise AssertionError(f"within {budget_s}s only {sorted(handles)!r} arrived of {sorted(wanted)!r}")
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=2).get("Messages", []):
            handles[m["Body"]] = m["ReceiptHandle"]
    return handles


def _arrivals(sqs, url: str, window_s: float) -> list[str]:
    """Bodies received over ``window_s`` seconds, each deleted on arrival."""
    seen: list[str] = []
    end = time.monotonic() + window_s
    while time.monotonic() < end:
        for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                     WaitTimeSeconds=1).get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
            seen.append(m["Body"])
    return seen


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ChangeMessageVisibility on the receipt handle of a message already deleted is refused and
    brings nothing back, while the same call on an in-flight sibling's handle releases that sibling
    for redelivery."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-cmvdel-"),
                           Attributes={"VisibilityTimeout": "300"}, tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), _GONE))

    for body in (_DELETED, _HELD):
        sqs.send_message(QueueUrl=url, MessageBody=body)
    handles = _take(sqs, url, {_DELETED, _HELD}, 60)
    sqs.delete_message(QueueUrl=url, ReceiptHandle=handles[_DELETED])

    got = _refused(lambda: sqs.change_message_visibility(
        QueueUrl=url, ReceiptHandle=handles[_DELETED], VisibilityTimeout=0))
    want = ("InvalidParameterValue",
            f"Value {handles[_DELETED]} for parameter ReceiptHandle is invalid. Reason: Message does "
            "not exist or is not available for visibility timeout change.")
    assert got == want, f"visibility change on a deleted message: expected {want!r}, got {got!r}"

    released = time.monotonic()
    sqs.change_message_visibility(QueueUrl=url, ReceiptHandle=handles[_HELD], VisibilityTimeout=0)
    again = _take(sqs, url, {_HELD}, 60)
    latency = time.monotonic() - released
    assert set(again) == {_HELD}, f"only the released sibling may come back, got {sorted(again)!r}"
    sqs.delete_message(QueueUrl=url, ReceiptHandle=again[_HELD])

    late = _arrivals(sqs, url, max(10.0, 3 * latency))
    assert late == [], f"the deleted message came back after the refused change: {late!r}"
    empty = {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "0"}
    deadline = time.monotonic() + 60
    depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
    while depth != empty and time.monotonic() < deadline:
        time.sleep(2)
        depth = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=sorted(empty))["Attributes"]
    assert depth == empty, f"the queue must be empty once both messages are gone, read {depth!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
