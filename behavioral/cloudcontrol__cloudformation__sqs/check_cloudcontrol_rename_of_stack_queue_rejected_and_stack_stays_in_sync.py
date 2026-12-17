"""cloudcontrol-rename-of-stack-queue-rejected-and-stack-stays-in-sync."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-rename-of-stack-queue-rejected-and-stack-stays-in-sync"
GROUP = "error-semantics"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

_MISSING_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _until_stack(cfn, stack_id: str, done: set, budget_s: float = 300.0) -> str:
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _tear_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    status = _until_stack(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _resource_drift(cfn, stack_id: str) -> dict:
    """Detect drift on the queue alone and return CloudFormation's drift row for it."""
    detection = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Queue")
    return detection["StackResourceDrift"]


def _request(cc, token: str, budget_s: float = 180.0) -> dict:
    """The progress event of a resource request once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's queue through Cloud Control is refused as a create-only change: SQS keeps
    the queue under its name, no queue appears under the new one and CloudFormation sees no drift,
    while patching the queue's timeout instead applies and drifts that one property.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-xsvc-rnq-")
    wanted = ctx.unique_name("sim2real-xsvc-rnqnew-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Queue": {"Type": "AWS::SQS::Queue",
                                "Properties": {"QueueName": name, "VisibilityTimeout": 30}}},
    }
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-rnstk-"),
                                TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _tear_stack(cfn, s))
    status = _until_stack(cfn, stack_id, {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE"})
    assert status == "CREATE_COMPLETE", f"the stack should create, got {status!r}"
    url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Queue")[
        "StackResourceDetail"]["PhysicalResourceId"]

    rename = [{"op": "replace", "path": "/QueueName", "value": wanted}]
    got = _refusal(lambda: cc.update_resource(TypeName="AWS::SQS::Queue", Identifier=url,
                                              PatchDocument=json.dumps(rename)))
    want = ("NotUpdatableException",
            "Invalid patch update: createOnlyProperties [/properties/QueueName] cannot be updated")
    assert got == want, f"expected {want!r}, got {got!r}"

    assert sqs.get_queue_url(QueueName=name)["QueueUrl"] == url, "the queue should keep its name and URL"
    absent = _refusal(lambda: sqs.get_queue_url(QueueName=wanted))
    assert absent == (_MISSING_QUEUE, "The specified queue does not exist."), (
        f"no queue should exist under the refused name, got {absent!r}"
    )
    held = _resource_drift(cfn, stack_id)["StackResourceDriftStatus"]
    assert held == "IN_SYNC", f"a refused patch should leave the queue in sync, got {held!r}"

    timeout = [{"op": "replace", "path": "/VisibilityTimeout", "value": 50}]
    token = cc.update_resource(TypeName="AWS::SQS::Queue", Identifier=url,
                               PatchDocument=json.dumps(timeout))["ProgressEvent"]["RequestToken"]
    event = _request(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"the timeout patch should apply, got {event!r}"
    applied = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert applied == {"VisibilityTimeout": "50"}, f"SQS should hold the patched timeout, got {applied!r}"
    row = _resource_drift(cfn, stack_id)
    moved = (row["StackResourceDriftStatus"],
             [(d["PropertyPath"], d["ExpectedValue"], d["ActualValue"]) for d in row["PropertyDifferences"]])
    assert moved == ("MODIFIED", [("/VisibilityTimeout", "30", "50")]), (
        f"the applied patch should drift exactly the timeout, got {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
