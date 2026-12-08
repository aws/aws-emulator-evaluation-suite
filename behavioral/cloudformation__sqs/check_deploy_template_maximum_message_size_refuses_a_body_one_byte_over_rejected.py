"""deploy-template-maximum-message-size-refuses-a-body-one-byte-over-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-template-maximum-message-size-refuses-a-body-one-byte-over-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_LIMIT = 1024
_GONE = "AWS.SimpleQueueService.NonExistentQueue"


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


def _settle(cfn, stack_id: str, budget_s: float = 240.0) -> str:
    """Poll the stack until it leaves every in-progress status; return the status it ends in."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the send was accepted, MessageId {result.get('MessageId')!r}")


def _drain(sqs, url: str, want: int, budget_s: float = 60.0) -> list[str]:
    """Receive and delete until ``want`` bodies are held; return them."""
    bodies: list[str] = []
    deadline = time.monotonic() + budget_s
    while len(bodies) < want:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for m in got.get("Messages", []):
            bodies.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if len(bodies) < want and time.monotonic() > deadline:
            raise AssertionError(f"received {len(bodies)} of {want} message(s) in {budget_s:.0f}s")
    return bodies


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A queue a template declares with MaximumMessageSize 1024 accepts a 1024-byte body and refuses
    1025 bytes, which a queue from the same template without the property accepts.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queue.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    capped_name = ctx.unique_name("sim2real-xsvc-cap-")
    open_name = ctx.unique_name("sim2real-xsvc-open-")
    label = [{"Key": "sim2real", "Value": CHECK}]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Capped": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": capped_name, "MaximumMessageSize": _LIMIT, "Tags": label}},
            "Unbounded": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": open_name, "Tags": label}},
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-size-"), TemplateBody=json.dumps(template),
        Tags=label)["StackId"]
    ctx.on_cleanup(_teardown(lambda: _remove_stack(cfn, stack_id), "ValidationError"))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it ended {status!r}"

    capped = sqs.get_queue_url(QueueName=capped_name)["QueueUrl"]
    unbounded = sqs.get_queue_url(QueueName=open_name)["QueueUrl"]
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Capped")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == capped, "the Capped resource's physical id is not the queue's URL"
    attr = sqs.get_queue_attributes(QueueUrl=capped, AttributeNames=["MaximumMessageSize"])
    assert attr["Attributes"].get("MaximumMessageSize") == str(_LIMIT), (
        f"MaximumMessageSize read back {attr['Attributes']!r}")

    at_limit = "a" * _LIMIT
    over = "b" * (_LIMIT + 1)
    sqs.send_message(QueueUrl=capped, MessageBody=at_limit)
    got = _refusal(lambda: sqs.send_message(QueueUrl=capped, MessageBody=over))
    assert got == ("InvalidParameterValue",
                   f"One or more parameters are invalid. Reason: Message must be shorter than "
                   f"{_LIMIT} bytes."), f"a {_LIMIT + 1}-byte body to the capped queue gave {got!r}"
    sqs.send_message(QueueUrl=unbounded, MessageBody=over)

    held = _drain(sqs, capped, 1)
    assert held == [at_limit], f"the capped queue delivered bodies of {[len(b) for b in held]!r} bytes"
    late = sqs.receive_message(QueueUrl=capped, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    extra = [len(m["Body"]) for m in late.get("Messages", [])]
    assert extra == [], f"the refused body was enqueued after all: sizes {extra!r}"
    passed = _drain(sqs, unbounded, 1)
    assert passed == [over], f"the unbounded queue delivered {[len(b) for b in passed]!r} bytes"

    _remove_stack(cfn, stack_id)
    code, message = _refusal(lambda: sqs.send_message(QueueUrl=capped, MessageBody=at_limit))
    assert (code, message) == (_GONE, "The specified queue does not exist."), (
        f"sending to the deleted stack's queue gave {(code, message)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
