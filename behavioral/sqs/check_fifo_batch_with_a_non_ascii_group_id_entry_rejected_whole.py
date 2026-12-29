"""fifo-batch-with-a-non-ascii-group-id-entry-rejected-whole."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-batch-with-a-non-ascii-group-id-entry-rejected-whole"
GROUP = "fifo-groups"
SERVICES = ["sqs"]

# The batch-level refusal ends without the period the single-send refusal carries.
_BATCH_REASON = "MessageGroupId can only include alphanumeric and punctuation characters. 1 to 128 in length"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected the batch to be refused, but it answered: {result!r}")


def _drain(sqs, url: str) -> dict[str, str]:
    """Body -> surfaced MessageGroupId for one receive of up to ten messages, each deleted."""
    got: dict[str, str] = {}
    page = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1, VisibilityTimeout=60,
        MessageSystemAttributeNames=["MessageGroupId"],
    )
    for m in page.get("Messages", []):
        got[m["Body"]] = m.get("Attributes", {}).get("MessageGroupId")
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


def _entries(tag: str, middle_group: str) -> list[dict]:
    return [
        {"Id": "before", "MessageBody": f"{tag}-before", "MessageGroupId": "zone-1"},
        {"Id": "middle", "MessageBody": f"{tag}-middle", "MessageGroupId": middle_group},
        {"Id": "after", "MessageBody": f"{tag}-after", "MessageGroupId": "zone-2"},
    ]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO SendMessageBatch with one entry whose MessageGroupId holds a non-ASCII letter is
    refused as a whole with InvalidParameterValue and enqueues none of its entries; the same
    batch with that letter's ASCII neighbour is accepted and every entry arrives in its group."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-batchgrp-") + ".fifo"
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    url_form = rf"https?://sqs\.{re.escape(ctx.region)}\.[^/]+/{re.escape(ctx.account)}/{re.escape(name)}"
    assert re.fullmatch(url_form, url), f"CreateQueue QueueUrl {url!r} does not have the form {url_form!r}"

    refused = _entries("refused", "région-7")
    got = _refusal(lambda: sqs.send_message_batch(QueueUrl=url, Entries=refused))
    assert got == ("InvalidParameterValue", _BATCH_REASON), (
        f"a FIFO batch with a non-ASCII group id entry gave {got!r}"
    )

    accepted = _entries("accepted", "region-7")
    resp = sqs.send_message_batch(QueueUrl=url, Entries=accepted)
    assert resp.get("Failed", []) == [], f"the ASCII batch had failed entries: {resp.get('Failed')!r}"
    ids = sorted(e["Id"] for e in resp.get("Successful", []))
    assert ids == ["after", "before", "middle"], f"Successful ids were {ids!r}"

    expected = {e["MessageBody"]: e["MessageGroupId"] for e in accepted}
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 30.0))
    seen: dict[str, str] = {}
    started = time.monotonic()
    while not set(expected) <= set(seen):
        if time.monotonic() - started > budget:
            raise AssertionError(f"received {sorted(seen)!r} in {budget:.0f}s, expected {sorted(expected)!r}")
        seen.update(_drain(sqs, url))
    latency = time.monotonic() - started
    # Hold absence of the refused batch over a window derived from the accepted batch's arrival.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.update(_drain(sqs, url))
    leaked = sorted(e["MessageBody"] for e in refused if e["MessageBody"] in seen)
    assert leaked == [], f"entries of the refused batch were enqueued: {leaked!r}"
    assert {b: seen[b] for b in expected} == expected, (
        f"surfaced group ids {seen!r} differ from those sent {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
