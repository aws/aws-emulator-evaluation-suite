"""queue-that-is-its-own-dead-letter-queue-keeps-an-exhausted-message-receivable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "queue-that-is-its-own-dead-letter-queue-keeps-an-exhausted-message-receivable"
GROUP = "dead-letter"
SERVICES = ["sqs"]

_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_BODY = "retry me in place"
_RECEIVES = 4
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _counts(sqs, url: str) -> tuple[str, str]:
    a = sqs.get_queue_attributes(
        QueueUrl=url,
        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
    )["Attributes"]
    return a["ApproximateNumberOfMessages"], a["ApproximateNumberOfMessagesNotVisible"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A queue whose redrive policy names itself keeps a message past maxReceiveCount: the same
    message keeps arriving, its receive count keeps rising, and it names the queue as its source.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    sqs = ctx.client("sqs")
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-selfdlq-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    policy = {"deadLetterTargetArn": arn, "maxReceiveCount": 1}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"RedrivePolicy": json.dumps(policy)})
    stored = json.loads(sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"])[
        "Attributes"]["RedrivePolicy"])
    assert stored == policy, f"self redrive policy read back as {stored!r}"

    sent = sqs.send_message(QueueUrl=url, MessageBody=_BODY)
    assert isinstance(sent.get("MessageId"), str) and _UUID.match(sent["MessageId"]), (
        f"SendMessage returned MessageId {sent.get('MessageId')!r}, not a UUID"
    )
    counts = []
    last = None
    for _ in range(_RECEIVES):
        got = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5, VisibilityTimeout=0,
                                  MessageSystemAttributeNames=["All"]).get("Messages", [])
        assert len(got) == 1, (
            f"receive {len(counts) + 1} returned {len(got)} message(s); counts so far {counts!r}"
        )
        last = got[0]
        assert last["MessageId"] == sent["MessageId"], (
            f"receive {len(counts) + 1} returned a different MessageId {last['MessageId']!r}"
        )
        assert last["Body"] == _BODY, f"receive {len(counts) + 1} returned body {last['Body']!r}"
        counts.append(int(last["Attributes"]["ApproximateReceiveCount"]))

    assert counts == sorted(set(counts)) and counts[-1] >= _RECEIVES, (
        f"receive counts {counts!r} did not keep rising past maxReceiveCount 1"
    )
    source = last["Attributes"].get("DeadLetterQueueSourceArn")
    assert source == arn, f"the exhausted message names source {source!r}, expected {arn!r}"

    sqs.delete_message(QueueUrl=url, ReceiptHandle=last["ReceiptHandle"])
    # The approximate counters settle after a delete; poll them to empty within a bound.
    budget_left = ctx.time_left()
    budget_left = 900.0 if budget_left is None else budget_left
    deadline = time.monotonic() + min(120, max(budget_left - 30, 5))
    while (left := _counts(sqs, url)) != ("0", "0") and time.monotonic() < deadline:
        time.sleep(2)
    assert left == ("0", "0"), f"queue (visible, in flight) after the delete read {left!r}"
    after = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=5).get("Messages", [])
    assert after == [], f"{len(after)} message(s) remained after deleting the only one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
