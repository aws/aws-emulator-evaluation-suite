"""standard-queue-batch-entry-group-id-over-128-characters-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-entry-group-id-over-128-characters-rejected"
GROUP = "batch-entry-validation"
SERVICES = ["sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_AT_LIMIT = "tenant/" + "q" * 121
_OVER_LIMIT = _AT_LIMIT + "z"


def _delete_queue_later(sqs, url: str):
    """Teardown for the queue at ``url`` that tolerates only its own not-found code."""

    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise

    return undo


def _take(sqs, url: str) -> dict:
    """Body -> MessageGroupId of what one short receive returns; each message is deleted."""
    out = {}
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                               MessageSystemAttributeNames=["MessageGroupId"])
    for msg in resp.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        out[msg["Body"]] = msg.get("Attributes", {}).get("MessageGroupId")
    return out


def _gather(sqs, url: str, expect: set, budget_s: float = 60.0) -> tuple:
    """(seconds until every body in ``expect`` was received, body -> group id of all received)."""
    start = time.monotonic()
    got: dict = {}
    while not expect <= set(got):
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"within {budget_s}s only {sorted(got)!r} arrived of {sorted(expect)!r}")
        got.update(_take(sqs, url))
    return time.monotonic() - start, got


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A standard queue's SendMessageBatch fails alone, as a sender fault, the entry whose
    MessageGroupId is 129 characters and never enqueues it; its 128-character neighbour and an
    ungrouped entry are delivered, the former carrying its group id verbatim.
    """
    assert len(_AT_LIMIT) == 128 and len(_OVER_LIMIT) == 129, "group id fixtures have wrong lengths"
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-sqs-bgrp-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_delete_queue_later(sqs, url))

    sent = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "atlimit", "MessageBody": "grp-128", "MessageGroupId": _AT_LIMIT},
        {"Id": "overlimit", "MessageBody": "grp-129", "MessageGroupId": _OVER_LIMIT},
        {"Id": "nogroup", "MessageBody": "grp-none"},
    ])
    ok_ids = sorted(e["Id"] for e in sent.get("Successful", []))
    assert ok_ids == ["atlimit", "nogroup"], f"Successful ids were {ok_ids!r}, expected atlimit and nogroup"
    failures = [(e["Id"], e["Code"], e["Message"], e["SenderFault"]) for e in sent.get("Failed", [])]
    # The batch entry carries the bare rule, without the value, wrapper or final period.
    want = [("overlimit", "InvalidParameterValue",
             "MessageGroupId can only include alphanumeric and punctuation characters. "
             "1 to 128 in length", True)]
    assert failures == want, f"the 129-character entry must fail alone as {want!r}, got {failures!r}"

    latency, got = _gather(sqs, url, {"grp-128", "grp-none"})
    end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < end:
        got.update(_take(sqs, url))
    assert got == {"grp-128": _AT_LIMIT, "grp-none": None}, (
        f"accepted entries must arrive with their own MessageGroupId (none for the ungrouped one), "
        f"got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
