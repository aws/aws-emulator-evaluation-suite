"""deploy-fifo-queue-without-content-deduplication-rejects-a-send-lacking-a-dedup-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-fifo-queue-without-content-deduplication-rejects-a-send-lacking-a-dedup-id"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_MISSING_ID = ("The queue should either have ContentBasedDeduplication enabled or "
               "MessageDeduplicationId provided explicitly")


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


def _final_status(cfn, stack_id: str, budget_s: float = 240.0) -> str:
    """The stack's status once nothing about it is in progress any more."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"the stack sat in {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """DeleteStack, then require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    end = _final_status(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"the stack delete ended {end!r}")


def _refused(fn) -> tuple[str, str]:
    """(code, message) ``fn`` was refused with; an accepted call raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"SQS accepted the call: {result!r}")


def _take_all(sqs, url: str, count: int, budget_s: float = 60.0) -> list[str]:
    """Receive and delete until ``count`` bodies arrived; the bodies in delivery order."""
    seen: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(seen) < count:
        reply = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in reply.get("Messages", []):
            seen.append(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if len(seen) < count and time.monotonic() > deadline:
            raise AssertionError(f"only {seen!r} arrived of {count} expected")
    return seen


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO queue a template deploys with ContentBasedDeduplication false refuses a send with no
    MessageDeduplicationId and enqueues nothing; an explicit id, or the twin queue with it true, is
    accepted.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/FIFO-queues-exactly-once-processing.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    strict_name = ctx.unique_name("sim2real-xsvc-strict-") + ".fifo"
    hashed_name = ctx.unique_name("sim2real-xsvc-hashed-") + ".fifo"
    marker = [{"Key": "sim2real", "Value": CHECK}]
    body = json.dumps({"order": 41, "state": "placed"})
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Strict": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": strict_name, "FifoQueue": True,
                "ContentBasedDeduplication": False, "Tags": marker}},
            "Hashed": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": hashed_name, "FifoQueue": True,
                "ContentBasedDeduplication": True, "Tags": marker}},
        },
        "Outputs": {"StrictUrl": {"Value": {"Ref": "Strict"}},
                    "HashedUrl": {"Value": {"Ref": "Hashed"}}},
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-dedup-"), TemplateBody=json.dumps(template),
        Tags=marker)["StackId"]
    ctx.on_cleanup(_teardown(lambda: _drop_stack(cfn, stack_id), "ValidationError"))
    status = _final_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    strict = sqs.get_queue_url(QueueName=strict_name)["QueueUrl"]
    hashed = sqs.get_queue_url(QueueName=hashed_name)["QueueUrl"]
    assert outputs == {"StrictUrl": strict, "HashedUrl": hashed}, (
        f"the stack's Ref outputs {outputs!r} are not the queues' URLs")
    for url, want in ((strict, "false"), (hashed, "true")):
        attrs = sqs.get_queue_attributes(
            QueueUrl=url, AttributeNames=["FifoQueue", "ContentBasedDeduplication"])["Attributes"]
        assert attrs == {"FifoQueue": "true", "ContentBasedDeduplication": want}, (
            f"queue attributes read back {attrs!r}, expected ContentBasedDeduplication {want!r}")

    got = _refused(lambda: sqs.send_message(QueueUrl=strict, MessageBody=body, MessageGroupId="g1"))
    assert got == ("InvalidParameterValue", _MISSING_ID), (
        f"a send with no deduplication id to the strict queue gave {got!r}")
    sqs.send_message(QueueUrl=hashed, MessageBody=body, MessageGroupId="g1")
    explicit = json.dumps({"order": 42, "state": "placed"})
    sqs.send_message(QueueUrl=strict, MessageBody=explicit, MessageGroupId="g1",
                     MessageDeduplicationId="order-42")

    assert _take_all(sqs, hashed, 1) == [body], "the twin queue did not deliver the hashed send"
    assert _take_all(sqs, strict, 1) == [explicit], "the strict queue lost the explicit-id send"
    after = sqs.receive_message(QueueUrl=strict, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    leaked = [m["Body"] for m in after.get("Messages", [])]
    assert leaked == [], f"the refused send reached the strict queue: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
