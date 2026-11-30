"""deploy-cfn-fifoqueue-change-replaces-standard-queue-with-new-fifo-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-fifoqueue-change-replaces-standard-queue-with-new-fifo-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_GONE = "AWS.SimpleQueueService.NonExistentQueue"
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

# FifoQueue is present only when the parameter asks for it, so the first deploy is a
# standard queue and the update flips nothing but that one create-only property.
_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"MakeFifo": {"Type": "String", "AllowedValues": ["true", "false"]}},
    "Conditions": {"WantFifo": {"Fn::Equals": [{"Ref": "MakeFifo"}, "true"]}},
    "Resources": {
        "Inbox": {
            "Type": "AWS::SQS::Queue",
            "Properties": {"FifoQueue": {"Fn::If": ["WantFifo", True, {"Ref": "AWS::NoValue"}]}},
        },
    },
    "Outputs": {
        "InboxUrl": {"Value": {"Ref": "Inbox"}},
        "InboxName": {"Value": {"Fn::GetAtt": ["Inbox", "QueueName"]}},
    },
})


def _stack_settles(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's first settled status, polled every few seconds."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        time.sleep(4)
    raise AssertionError(f"stack never settled in {budget_s}s; last status {status!r}")


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _stack_settles(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {final!r}")


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(sqs, url: str, budget_s: float = 90.0) -> tuple:
    """Poll the old queue until SQS stops serving it; queue deletion propagates eventually."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the replaced queue was still served after {budget_s}s")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Setting FifoQueue on a deployed standard queue is a replacing change: the change set says
    so, the update builds a new .fifo queue, deletes the old one and keeps none of its messages.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-resource-sqs-queue.html
    """
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-fifoflip-"),
        TemplateBody=_TEMPLATE,
        Parameters=[{"ParameterKey": "MakeFifo", "ParameterValue": "false"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    created = _stack_settles(cfn, stack_id)
    assert created == "CREATE_COMPLETE", f"the standard-queue stack ended in {created!r}"

    before = _outputs(cfn, stack_id)
    old_url, old_name = before["InboxUrl"], before["InboxName"]
    old_attrs = sqs.get_queue_attributes(QueueUrl=old_url, AttributeNames=["All"])["Attributes"]
    assert "FifoQueue" not in old_attrs, (
        f"the first deploy must be a standard queue; FifoQueue read {old_attrs.get('FifoQueue')!r}")
    sqs.send_message(QueueUrl=old_url, MessageBody="left-on-the-standard-queue")

    change_set = cfn.create_change_set(
        StackName=stack_id,
        ChangeSetName=ctx.unique_name("sim2real-xsvc-fifoflip-cs-"),
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "MakeFifo", "ParameterValue": "true"}],
    )["Id"]
    deadline = time.monotonic() + 180
    while True:
        described = cfn.describe_change_set(ChangeSetName=change_set)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        assert time.monotonic() < deadline, f"change set stuck in {described['Status']!r}"
        time.sleep(3)
    assert described["Status"] == "CREATE_COMPLETE", (
        f"the change set must compute; it ended {described['Status']!r}: "
        f"{described.get('StatusReason')!r}")
    changes = [c["ResourceChange"] for c in described["Changes"]]
    assert [(c["LogicalResourceId"], c["Action"], c["Replacement"]) for c in changes] == [
        ("Inbox", "Modify", "True")], (
        f"expected one replacing Modify of Inbox; the change set listed {changes!r}")
    recreation = [(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                  for d in changes[0]["Details"]]
    assert recreation == [("FifoQueue", "Always")], (
        f"FifoQueue must be the one property that always forces recreation; got {recreation!r}")

    cfn.execute_change_set(ChangeSetName=change_set)
    updated = _stack_settles(cfn, stack_id)
    assert updated == "UPDATE_COMPLETE", f"the replacing update ended in {updated!r}"

    after = _outputs(cfn, stack_id)
    new_url, new_name = after["InboxUrl"], after["InboxName"]
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Inbox")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == new_url and new_url != old_url, (
        "the logical id must now point at a different queue url; "
        f"physical changed={physical != old_url!r}, matches Ref={physical == new_url!r}")
    assert new_name.endswith(".fifo") and new_name != old_name, (
        f"a generated FIFO queue name carries the .fifo suffix; got {new_name!r}")
    assert sqs.get_queue_url(QueueName=new_name)["QueueUrl"] == new_url, (
        "SQS must resolve the new name to the url the stack reports")

    assert _gone(sqs, old_url) == (_GONE, "The specified queue does not exist."), (
        "the standard queue must be deleted by the replacement")
    new_attrs = sqs.get_queue_attributes(QueueUrl=new_url, AttributeNames=["All"])["Attributes"]
    assert new_attrs.get("FifoQueue") == "true", (
        f"the replacement must be a FIFO queue; FifoQueue read {new_attrs.get('FifoQueue')!r}")

    refused = _refusal(lambda: sqs.send_message(QueueUrl=new_url, MessageBody="no-group"))
    assert refused == ("MissingParameter",
                       "The request must contain the parameter MessageGroupId."), (
        f"a send with no MessageGroupId to the new FIFO queue answered {refused!r}")

    sqs.send_message(QueueUrl=new_url, MessageBody="first-on-the-fifo-queue",
                     MessageGroupId="g1", MessageDeduplicationId="d1")
    bodies: list = []
    for _ in range(6):
        got = sqs.receive_message(QueueUrl=new_url, MaxNumberOfMessages=10,
                                  WaitTimeSeconds=5).get("Messages", [])
        bodies.extend(m["Body"] for m in got)
        if bodies:
            break
    assert bodies == ["first-on-the-fifo-queue"], (
        f"the new queue must hold only what was sent to it after replacement; got {bodies!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
