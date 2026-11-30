"""deploy-queue-name-change-replaces-the-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-queue-name-change-replaces-the-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_GONE_CODE = "AWS.SimpleQueueService.NonExistentQueue"

_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"NameOfQueue": {"Type": "String"}},
    "Resources": {
        "WorkQueue": {
            "Type": "AWS::SQS::Queue",
            "Properties": {
                "QueueName": {"Ref": "NameOfQueue"},
                "VisibilityTimeout": 45,
                "Tags": [{"Key": "sim2real", "Value": "queue-name-replacement"}],
            },
        }
    },
    "Outputs": {"WorkQueueUrl": {"Value": {"Ref": "WorkQueue"}}},
}


def _stack_status_until(cf, stack_id, done, budget_s=600.0):
    """Read DescribeStacks every 3 s until the status leaves its in-progress form; return it."""
    stop = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            assert stack["StackStatus"] in done, (
                f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
            )
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _remove_stack(cf, stack_id):
    """Delete the stack by id and raise unless it reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    _stack_status_until(cf, stack_id, {"DELETE_COMPLETE"}, budget_s=900.0)


def _queue_url_once_deleted(sqs, name, budget_s=120.0):
    """GetQueueUrl for ``name`` until SQS stops resolving it; return the refusal."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            sqs.get_queue_url(QueueName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > stop:
            raise AssertionError(f"queue {name!r} still resolves {budget_s:.0f}s after replacement")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A new QueueName on a deployed AWS::SQS::Queue is a replacement: the change set says so,
    the update builds a queue under the new name, and the queue under the old name is deleted.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qrename-")
    first_name = ctx.unique_name("sim2real-xsvc-qa-")
    second_name = ctx.unique_name("sim2real-xsvc-qb-")
    body = json.dumps(_TEMPLATE)

    stack_id = cf.create_stack(
        StackName=stack_name, TemplateBody=body,
        Parameters=[{"ParameterKey": "NameOfQueue", "ParameterValue": first_name}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    _stack_status_until(cf, stack_id, {"CREATE_COMPLETE"})

    first_url = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="WorkQueue"
    )["StackResourceDetail"]["PhysicalResourceId"]
    resolved = sqs.get_queue_url(QueueName=first_name)["QueueUrl"]
    assert resolved == first_url, (
        f"GetQueueUrl for the deployed name gave {resolved!r}, the stack recorded {first_url!r}"
    )
    sqs.send_message(QueueUrl=first_url, MessageBody="sim2real-before-rename")

    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-xsvc-cs-"),
        UsePreviousTemplate=True, ChangeSetType="UPDATE",
        Parameters=[{"ParameterKey": "NameOfQueue", "ParameterValue": second_name}],
    )["Id"]
    cf.get_waiter("change_set_create_complete").wait(
        ChangeSetName=change_set_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    changes = cf.describe_change_set(ChangeSetName=change_set_id)["Changes"]
    planned = [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"))
        for c in changes
    ]
    assert planned == [("WorkQueue", "Modify", "True")], (
        f"a QueueName change was planned as {planned!r}, not a replacement of WorkQueue"
    )
    recreated = sorted(
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in changes[0]["ResourceChange"]["Details"]
    )
    assert ("QueueName", "Always") in recreated, (
        f"change set details {recreated!r} do not mark QueueName as always recreating"
    )

    cf.execute_change_set(ChangeSetName=change_set_id)
    stack = _stack_status_until(cf, stack_id, {"UPDATE_COMPLETE"})

    second_url = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="WorkQueue"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert second_url != first_url, (
        f"the physical id stayed {first_url!r} although QueueName changed"
    )
    output = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["WorkQueueUrl"]
    assert output == second_url, f"Ref of WorkQueue is {output!r}, the resource is {second_url!r}"
    assert sqs.get_queue_url(QueueName=second_name)["QueueUrl"] == second_url, (
        f"the new name {second_name!r} does not resolve to the stack's queue"
    )
    attrs = sqs.get_queue_attributes(
        QueueUrl=second_url, AttributeNames=["VisibilityTimeout", "QueueArn"]
    )["Attributes"]
    assert attrs["VisibilityTimeout"] == "45", (
        f"the replacement queue has VisibilityTimeout {attrs['VisibilityTimeout']!r}, not '45'"
    )
    assert attrs["QueueArn"].endswith(f":{second_name}"), (
        f"the replacement queue ARN does not end in the new name: {attrs['QueueArn'].split(':')[-1]!r}"
    )

    gone = _queue_url_once_deleted(sqs, first_name)
    assert gone == (_GONE_CODE, "The specified queue does not exist."), (
        f"the queue under the old name answered GetQueueUrl with {gone!r}"
    )

    sqs.send_message(QueueUrl=second_url, MessageBody="sim2real-after-rename")
    bodies = []
    stop = time.monotonic() + 60
    while "sim2real-after-rename" not in bodies and time.monotonic() < stop:
        for msg in sqs.receive_message(
            QueueUrl=second_url, MaxNumberOfMessages=10, WaitTimeSeconds=5
        ).get("Messages", []):
            bodies.append(msg["Body"])
            sqs.delete_message(QueueUrl=second_url, ReceiptHandle=msg["ReceiptHandle"])
    assert bodies == ["sim2real-after-rename"], (
        f"the replacement queue delivered {bodies!r}; it should start empty and carry only the new send"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
