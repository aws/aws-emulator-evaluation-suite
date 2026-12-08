"""standard-queue-batch-entry-with-deduplication-id-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "standard-queue-batch-entry-with-deduplication-id-rejected"
GROUP = "batch-entry-validation"
SERVICES = ["sqs"]

_MISSING_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"
_TOKEN = "order-7731-attempt-1"


def _drop_on_cleanup(sqs, url: str):
    """DeleteQueue for ``url``; only the queue's own not-found code counts as already gone."""

    def drop() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _MISSING_QUEUE:
                raise

    return drop


def _pull(sqs, url: str) -> list:
    """One short receive; every message returned is deleted and its body kept."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        bodies.append(msg["Body"])
    return bodies


def _collect(sqs, url: str, wanted: set, budget_s: float = 60.0) -> tuple:
    """(seconds until every body in ``wanted`` arrived, every body seen on the way)."""
    began = time.monotonic()
    seen: list = []
    while not wanted <= set(seen):
        if time.monotonic() - began > budget_s:
            raise AssertionError(f"after {budget_s}s only {sorted(seen)!r} arrived of {sorted(wanted)!r}")
        seen.extend(_pull(sqs, url))
    return time.monotonic() - began, seen


def _quiet_window(sqs, url: str, latency_s: float) -> list:
    """Bodies delivered over max(10 s, 3 x the measured delivery latency)."""
    end = time.monotonic() + max(10.0, 3 * latency_s)
    seen: list = []
    while time.monotonic() < end:
        seen.extend(_pull(sqs, url))
    return seen


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a standard queue a SendMessageBatch entry carrying MessageDeduplicationId fails alone as a
    sender fault and is never enqueued, while its siblings, one with a MessageGroupId, are delivered;
    the same entry without the id is then accepted and delivered.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-sqs-bdedup-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_drop_on_cleanup(sqs, url))

    answer = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "plain", "MessageBody": "batch-plain"},
        {"Id": "dedup", "MessageBody": "batch-dedup", "MessageDeduplicationId": _TOKEN},
        {"Id": "tenant", "MessageBody": "batch-tenant", "MessageGroupId": "tenant-a"},
    ])
    accepted = sorted(e["Id"] for e in answer.get("Successful", []))
    assert accepted == ["plain", "tenant"], (
        f"only the entries without MessageDeduplicationId may succeed; Successful ids {accepted!r}")
    refused = [(e["Id"], e["Code"], e["Message"], e["SenderFault"]) for e in answer.get("Failed", [])]
    # The batch entry carries the bare reason, without the single-call "Value ... Reason:" wrapper.
    expected = [("dedup", "InvalidParameterValue",
                 "The request include parameter that is not valid for this queue type", True)]
    assert refused == expected, f"the deduplication-id entry must fail alone as {expected!r}, got {refused!r}"

    latency, seen = _collect(sqs, url, {"batch-plain", "batch-tenant"})
    seen.extend(_quiet_window(sqs, url, latency))
    assert set(seen) == {"batch-plain", "batch-tenant"}, (
        f"only the two accepted entries may be delivered, saw {sorted(seen)!r}")

    retry = sqs.send_message_batch(QueueUrl=url, Entries=[
        {"Id": "dedup", "MessageBody": "batch-dedup"},
    ])
    assert [e["Id"] for e in retry.get("Successful", [])] == ["dedup"] and not retry.get("Failed"), (
        f"the entry without MessageDeduplicationId must be accepted, got {retry!r}")
    _, delivered = _collect(sqs, url, {"batch-dedup"})
    assert set(delivered) <= {"batch-dedup", "batch-plain", "batch-tenant"}, (
        f"the queue delivered a body it never accepted: {sorted(delivered)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
