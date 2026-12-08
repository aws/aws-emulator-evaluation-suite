"""deploy-content-based-deduplication-delivers-a-repeated-body-once."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-content-based-deduplication-delivers-a-repeated-body-once"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]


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


def _await_stack(cfn, stack_id: str, budget_s: float = 240.0) -> str:
    """Wait out every in-progress status of the stack and return where it landed."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack status {status!r} did not settle in {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    landed = _await_stack(cfn, stack_id)
    if landed != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended {landed!r}")


def _consume(sqs, url: str, count: int, budget_s: float = 60.0) -> list[tuple[str, str]]:
    """Receive and delete ``count`` messages; (body, MessageDeduplicationId) in delivery order."""
    out: list[tuple[str, str]] = []
    deadline = time.monotonic() + budget_s
    while len(out) < count:
        reply = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["MessageDeduplicationId"])
        for msg in reply.get("Messages", []):
            out.append((msg["Body"], msg.get("Attributes", {}).get("MessageDeduplicationId", "")))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(out) < count and time.monotonic() > deadline:
            raise AssertionError(f"{len(out)} of {count} messages arrived: {out!r}")
    return out


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:deploy", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """On a FIFO queue a template deploys with ContentBasedDeduplication, a repeated body is
    delivered once under the SHA-256 of that body as its deduplication id, while an explicit id on
    the same body overrides the hash and is delivered again.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    queue_name = ctx.unique_name("sim2real-xsvc-cbd-") + ".fifo"
    label = [{"Key": "sim2real", "Value": CHECK}]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Ledger": {"Type": "AWS::SQS::Queue", "Properties": {
            "QueueName": queue_name, "FifoQueue": True, "ContentBasedDeduplication": True,
            "Tags": label}}},
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-cbd-"), TemplateBody=json.dumps(template),
        Tags=label)["StackId"]
    ctx.on_cleanup(_teardown(lambda: _delete_stack(cfn, stack_id), "ValidationError"))
    status = _await_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Ledger")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == url, "the Ledger resource's physical id is not the queue's URL"

    first = json.dumps({"entry": "debit", "amount": 17})
    second = json.dumps({"entry": "credit", "amount": 17})
    sqs.send_message(QueueUrl=url, MessageBody=first, MessageGroupId="book")
    sqs.send_message(QueueUrl=url, MessageBody=first, MessageGroupId="book")
    sqs.send_message(QueueUrl=url, MessageBody=second, MessageGroupId="book")
    sqs.send_message(QueueUrl=url, MessageBody=first, MessageGroupId="book",
                     MessageDeduplicationId="replay-1")

    def digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    delivered = _consume(sqs, url, 3)
    want = [(first, digest(first)), (second, digest(second)), (first, "replay-1")]
    assert delivered == want, f"the queue delivered {delivered!r}, expected {want!r}"
    tail = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    extra = [m["Body"] for m in tail.get("Messages", [])]
    assert extra == [], f"the repeated body was delivered a second time: {extra!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
