"""deploy-getatt-arn-as-redrive-target-moves-a-twice-received-message-to-that-queue."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-getatt-arn-as-redrive-target-moves-a-twice-received-message-to-that-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_LABEL = "getatt-arn-redrive"
_STACK_DEADLINE_S = 600.0
_SETTLED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
            "DELETE_COMPLETE", "DELETE_FAILED"}


def _budget_s(ctx, cap_s):
    """cap_s, bounded by what the runner has left less a margin for the wait's own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _settle(ctx, cfn, stack_id, done):
    """Poll DescribeStacks by id until its status is in ``done``; return that status."""
    deadline = time.monotonic() + _budget_s(ctx, _STACK_DEADLINE_S)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        assert time.monotonic() < deadline, f"stack {stack_id} still {status!r}"
        time.sleep(2)


def _teardown_stack(ctx, cfn, stack_id):
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    cfn.delete_stack(StackName=stack_id)
    end = _settle(ctx, cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {end!r}")


def _receive(sqs, url, wait_s, **extra):
    return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s,
                               MessageSystemAttributeNames=["All"], **extra).get("Messages", [])


def _attr_code(sqs, url):
    """GetQueueAttributes' ``(code, message)`` refusal for ``url``, or ``("exists", "")``."""
    try:
        sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "exists", ""


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Fn::GetAtt Arn of an AWS::SQS::Queue is that queue's ARN: used as another queue's
    deadLetterTargetArn, a message received past maxReceiveCount moves into it intact.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sqs-queue.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    tag = [{"Key": "sim2real", "Value": _LABEL}]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Parked": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": ctx.unique_name("sim2real-xsvc-parked-"), "Tags": tag}},
            "Work": {"Type": "AWS::SQS::Queue", "Properties": {
                "QueueName": ctx.unique_name("sim2real-xsvc-work-"), "Tags": tag,
                "VisibilityTimeout": 1,
                "RedrivePolicy": {"deadLetterTargetArn": {"Fn::GetAtt": ["Parked", "Arn"]},
                                  "maxReceiveCount": 1}}},
        },
        "Outputs": {
            "ParkedArn": {"Value": {"Fn::GetAtt": ["Parked", "Arn"]}},
            "ParkedUrl": {"Value": {"Ref": "Parked"}},
            "WorkUrl": {"Value": {"Ref": "Work"}},
            "WorkArn": {"Value": {"Fn::GetAtt": ["Work", "Arn"]}},
        },
    }
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-redrive-"),
                                TemplateBody=json.dumps(template), Tags=tag)["StackId"]
    ctx.on_cleanup(lambda: _teardown_stack(ctx, cfn, stack_id))
    status = _settle(ctx, cfn, stack_id, _SETTLED)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}, expected 'CREATE_COMPLETE'"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}

    for logical in ("Parked", "Work"):
        attrs = sqs.get_queue_attributes(QueueUrl=out[f"{logical}Url"],
                                         AttributeNames=["QueueArn"])["Attributes"]
        assert out[f"{logical}Arn"] == attrs["QueueArn"], (
            f"GetAtt {logical}.Arn {out[logical + 'Arn']!r} is not SQS's QueueArn "
            f"{attrs['QueueArn']!r}")
    redrive = json.loads(sqs.get_queue_attributes(
        QueueUrl=out["WorkUrl"], AttributeNames=["RedrivePolicy"])["Attributes"]["RedrivePolicy"])
    assert redrive == {"deadLetterTargetArn": out["ParkedArn"], "maxReceiveCount": 1}, (
        f"the work queue's RedrivePolicy should name the GetAtt ARN once: {redrive!r}")

    body = f"redrive {ctx.unique_name('m-')}"
    sent = sqs.send_message(QueueUrl=out["WorkUrl"], MessageBody=body)["MessageId"]
    first = []
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while not first and time.monotonic() < deadline:
        first = _receive(sqs, out["WorkUrl"], 5)
    assert [(m["MessageId"], m["Attributes"]["ApproximateReceiveCount"]) for m in first] == [
        (sent, "1")], f"the first receive should return the message once: {first!r}"

    # Not deleted: once its visibility lapses the next receive exceeds maxReceiveCount.
    moved = []
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while not moved and time.monotonic() < deadline:
        again = _receive(sqs, out["WorkUrl"], 2)
        assert again == [], f"a message past maxReceiveCount came back from the work queue: {again!r}"
        moved = _receive(sqs, out["ParkedUrl"], 2)
    assert [(m["MessageId"], m["Body"]) for m in moved] == [(sent, body)], (
        f"the GetAtt-named queue should hold the redriven message intact: {moved!r}")
    assert moved[0]["Attributes"].get("DeadLetterQueueSourceArn") == out["WorkArn"], (
        f"the moved message should name its source queue: {moved[0]['Attributes']!r}")

    sources = [u for page in sqs.get_paginator("list_dead_letter_source_queues").paginate(
        QueueUrl=out["ParkedUrl"]) for u in page.get("queueUrls", [])]
    assert sources == [out["WorkUrl"]], f"the dead-letter queue's sources were {sources!r}"

    _teardown_stack(ctx, cfn, stack_id)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        code = _attr_code(sqs, out["ParkedUrl"])
        if code != ("exists", "") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert code == ("AWS.SimpleQueueService.NonExistentQueue",
                    "The specified queue does not exist."), (
        f"the stack's dead-letter queue should be gone after delete, got {code!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
