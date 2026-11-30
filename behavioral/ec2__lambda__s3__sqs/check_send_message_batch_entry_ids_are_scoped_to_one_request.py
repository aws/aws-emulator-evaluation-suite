"""send-message-batch-entry-ids-are-scoped-to-one-request."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-entry-ids-are-scoped-to-one-request"
GROUP = "send-batch"
SERVICES = ["sqs"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Batch entry Ids only need to be unique within one request: a second batch reusing the same Ids
    is accepted, and identical bodies under distinct Ids on a standard queue stay separate messages.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatch.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-scn-q-"),
                           Attributes={"VisibilityTimeout": "60"},
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    body = json.dumps({"requestId": ctx.unique_name("req-"), "amount": 15234.56})

    sent: dict[str, str] = {}
    for attempt in ("first", "second"):
        resp = sqs.send_message_batch(QueueUrl=url, Entries=[
            {"Id": "entry-1", "MessageBody": body},
            {"Id": "entry-2", "MessageBody": body},
        ])
        assert "Failed" not in resp or resp["Failed"] == [], (
            f"the {attempt} batch reusing Ids entry-1/entry-2 reported Failed {resp['Failed']!r}; "
            f"Ids are scoped to one request"
        )
        assert sorted(e["Id"] for e in resp["Successful"]) == ["entry-1", "entry-2"], (
            f"the {attempt} batch reported Successful {resp['Successful']!r}"
        )
        for entry in resp["Successful"]:
            sent[entry["MessageId"]] = f"{attempt}/{entry['Id']}"
    assert len(sent) == 4, (
        f"two batches of two entries minted {len(sent)} distinct MessageIds ({sorted(sent.values())!r}); "
        f"a standard queue never deduplicates by body or by entry Id, so expected 4"
    )

    received = _drain(sqs, url, want=4, timeout_s=90.0)
    by_id = {m["MessageId"]: m["Body"] for m in received}
    assert sorted(by_id) == sorted(sent), (
        f"the queue delivered MessageIds for {sorted(sent.get(i, 'unknown') for i in by_id)!r}, "
        f"expected all of {sorted(sent.values())!r}"
    )
    assert set(by_id.values()) == {body}, (
        f"every delivered message must carry the published body, got {sorted(set(by_id.values()))!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drain(sqs, url: str, *, want: int, timeout_s: float) -> list[dict]:
    """Receive and delete until ``want`` distinct MessageIds arrived; raises naming the count."""
    got: list[dict] = []
    deadline = time.monotonic() + timeout_s
    while len({m["MessageId"] for m in got}) < want:
        if time.monotonic() >= deadline:
            raise AssertionError(f"only {len(got)} of {want} messages arrived within {timeout_s}s")
        resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for m in resp.get("Messages", []):
            got.append(m)
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return got


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
