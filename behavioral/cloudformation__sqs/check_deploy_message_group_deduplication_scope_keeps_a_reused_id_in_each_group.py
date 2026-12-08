"""deploy-message-group-deduplication-scope-keeps-a-reused-id-in-each-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-message-group-deduplication-scope-keeps-a-reused-id-in-each-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_SHARED_ID = "shipment-7"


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


def _until_settled(cfn, stack_id: str, budget_s: float = 240.0) -> str:
    """Read the stack until its status is no longer in progress; that status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the stack was still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _tear_stack(cfn, stack_id: str) -> None:
    """Delete the stack and insist on DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    end = _until_settled(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion finished as {end!r}")


def _collect(sqs, url: str, count: int, budget_s: float = 60.0) -> list[tuple[str, str]]:
    """Receive and delete until ``count`` arrived; sorted (MessageGroupId, body) pairs."""
    pairs: list[tuple[str, str]] = []
    deadline = time.monotonic() + budget_s
    while len(pairs) < count:
        reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                    MessageSystemAttributeNames=["MessageGroupId"])
        for msg in reply.get("Messages", []):
            pairs.append((msg.get("Attributes", {}).get("MessageGroupId", ""), msg["Body"]))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(pairs) < count and time.monotonic() > deadline:
            raise AssertionError(f"{len(pairs)} of {count} arrived in {budget_s:.0f}s: {pairs!r}")
    return sorted(pairs)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:deploy", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """With DeduplicationScope messageGroup from a template, one MessageDeduplicationId sent in two
    message groups is delivered in both; the template's queue-scoped twin delivers it only once.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/enable-high-throughput-fifo.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    per_group = ctx.unique_name("sim2real-xsvc-pergroup-") + ".fifo"
    per_queue = ctx.unique_name("sim2real-xsvc-perqueue-") + ".fifo"
    tag = [{"Key": "sim2real", "Value": CHECK}]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "PerGroup": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": per_group, "FifoQueue": True, "DeduplicationScope": "messageGroup",
                "FifoThroughputLimit": "perMessageGroupId", "Tags": tag}},
            "PerQueue": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": per_queue, "FifoQueue": True, "DeduplicationScope": "queue",
                "FifoThroughputLimit": "perQueue", "Tags": tag}},
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-scope-"), TemplateBody=json.dumps(template),
        Tags=tag)["StackId"]
    ctx.on_cleanup(_teardown(lambda: _tear_stack(cfn, stack_id), "ValidationError"))
    status = _until_settled(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    urls = {}
    for logical, name, scope, limit in (("PerGroup", per_group, "messageGroup", "perMessageGroupId"),
                                        ("PerQueue", per_queue, "queue", "perQueue")):
        url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
        physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
            "StackResourceDetail"]["PhysicalResourceId"]
        assert physical == url, f"{logical}'s physical id is not its queue's URL"
        attrs = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["DeduplicationScope", "FifoThroughputLimit"])["Attributes"]
        assert attrs == {"DeduplicationScope": scope, "FifoThroughputLimit": limit}, (
            f"{logical} read back {attrs!r}")
        urls[logical] = url

    for url in urls.values():
        for group in ("east", "west"):
            sqs.send_message(QueueUrl=url, MessageBody=f"crate for {group}",
                             MessageGroupId=group, MessageDeduplicationId=_SHARED_ID)

    both = _collect(sqs, urls["PerGroup"], 2)
    assert both == [("east", "crate for east"), ("west", "crate for west")], (
        f"the messageGroup-scoped queue delivered {both!r}")
    once = _collect(sqs, urls["PerQueue"], 1)
    assert once == [("east", "crate for east")], f"the queue-scoped queue delivered {once!r}"
    rest = sqs.receive_message(QueueUrl=urls["PerQueue"], MaxNumberOfMessages=10, WaitTimeSeconds=5)
    dupes = [m["Body"] for m in rest.get("Messages", [])]
    assert dupes == [], f"the queue-scoped queue also delivered the reused id: {dupes!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
