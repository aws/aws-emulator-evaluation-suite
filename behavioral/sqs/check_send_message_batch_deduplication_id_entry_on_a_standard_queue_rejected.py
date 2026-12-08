"""send-message-batch-deduplication-id-entry-on-a-standard-queue-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "send-message-batch-deduplication-id-entry-on-a-standard-queue-rejected"
GROUP = "batch-validation"
SERVICES = ["sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's not-found code raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SendMessageBatch entry carrying a MessageDeduplicationId on a standard queue is refused,
    the refused body is never delivered, and its sibling entry lands.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessageBatchRequestEntry.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-stdbatchdedup-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))

    run_id = uuid.uuid4().hex[:8]
    token = f"tok-{run_id}"
    plain, tokened = f"plain-{run_id}", f"tokened-{run_id}"
    out = sqs.send_message_batch(
        QueueUrl=url,
        Entries=[
            {"Id": "plain", "MessageBody": plain},
            {"Id": "tokened", "MessageBody": tokened, "MessageDeduplicationId": token},
        ],
    )
    failed = {e["Id"]: e for e in out.get("Failed", [])}
    assert set(failed) == {"tokened"}, f"failed entry ids were {sorted(failed)!r}"
    got = (failed["tokened"]["Code"], failed["tokened"]["Message"],
           failed["tokened"]["SenderFault"])
    assert got == ("InvalidParameterValue",
                   "The request include parameter that is not valid for this queue type",
                   True), f"the refused entry reported {got!r}"
    landed = [e["Id"] for e in out.get("Successful", [])]
    assert landed == ["plain"], f"successful entry ids were {landed!r}"

    # The legal neighbour: the same entry without the deduplication id is accepted.
    again = sqs.send_message_batch(
        QueueUrl=url, Entries=[{"Id": "tokened", "MessageBody": f"{tokened}-plain"}]
    )
    assert not again.get("Failed"), f"the entry without a token failed: {again['Failed']!r}"

    bodies: list[str] = []
    deadline = time.monotonic() + 60
    while len(bodies) < 2 and time.monotonic() < deadline:
        for m in sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    # One more long poll: a refused body that was stored anyway would surface here.
    extra = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    bodies.extend(m["Body"] for m in extra.get("Messages", []))
    assert sorted(bodies) == sorted([plain, f"{tokened}-plain"]), (
        f"the queue delivered {sorted(bodies)!r}; the refused entry's body must never appear"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
