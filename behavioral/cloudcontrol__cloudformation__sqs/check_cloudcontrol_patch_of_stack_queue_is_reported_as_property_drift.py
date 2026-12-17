"""cloudcontrol-patch-of-stack-queue-is-reported-as-property-drift."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-patch-of-stack-queue-is-reported-as-property-drift"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

_STACK_DONE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}


def _stack_status(cfn, stack_id: str, done: set, budget_s: float = 300.0) -> str:
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    status = _stack_status(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _settle(cc, token: str, budget_s: float = 180.0) -> dict:
    """The progress event of a resource request once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drift(cfn, stack_id: str, budget_s: float = 240.0) -> dict:
    """Run stack drift detection and return its finished status."""
    detection = cfn.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    stop = time.monotonic() + budget_s
    while True:
        got = cfn.describe_stack_drift_detection_status(StackDriftDetectionId=detection)
        if got["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"drift detection still in progress after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Cloud Control patch to a queue a stack declares changes the queue in SQS and makes
    CloudFormation drift detection report that queue MODIFIED on exactly the patched property,
    while its untouched sibling in the same stack stays IN_SYNC.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    patched_name = ctx.unique_name("sim2real-xsvc-drfta-")
    steady_name = ctx.unique_name("sim2real-xsvc-drftb-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Patched": {"Type": "AWS::SQS::Queue",
                        "Properties": {"QueueName": patched_name, "VisibilityTimeout": 30}},
            "Steady": {"Type": "AWS::SQS::Queue",
                       "Properties": {"QueueName": steady_name, "VisibilityTimeout": 30}},
        },
    }
    stack_name = ctx.unique_name("sim2real-xsvc-drft-")
    stack_id = cfn.create_stack(StackName=stack_name, TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _delete_stack(cfn, s))
    status = _stack_status(cfn, stack_id, _STACK_DONE)
    assert status == "CREATE_COMPLETE", f"the stack should create, got {status!r}"

    patched_url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Patched")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert patched_url == sqs.get_queue_url(QueueName=patched_name)["QueueUrl"], (
        "the stack's physical id for the queue should be the URL SQS reports for its name"
    )

    baseline = _drift(cfn, stack_id)
    assert (baseline["DetectionStatus"], baseline["StackDriftStatus"]) == ("DETECTION_COMPLETE", "IN_SYNC"), (
        f"a fresh stack should be in sync, got {baseline['DetectionStatus']!r}/{baseline['StackDriftStatus']!r}"
    )

    patch = [{"op": "replace", "path": "/VisibilityTimeout", "value": 45}]
    token = cc.update_resource(TypeName="AWS::SQS::Queue", Identifier=patched_url,
                               PatchDocument=json.dumps(patch))["ProgressEvent"]["RequestToken"]
    event = _settle(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"the patch should apply, got {event!r}"
    live = sqs.get_queue_attributes(QueueUrl=patched_url, AttributeNames=["VisibilityTimeout"])["Attributes"]
    assert live == {"VisibilityTimeout": "45"}, f"SQS should report the patched timeout, got {live!r}"

    after = _drift(cfn, stack_id)
    assert (after["DetectionStatus"], after["StackDriftStatus"], after.get("DriftedStackResourceCount")) == (
        "DETECTION_COMPLETE", "DRIFTED", 1), (
        f"exactly one resource should drift, got {after['DetectionStatus']!r}/"
        f"{after['StackDriftStatus']!r}/{after.get('DriftedStackResourceCount')!r}"
    )
    rows, more = {}, {}
    while True:
        page = cfn.describe_stack_resource_drifts(StackName=stack_id, **more)
        rows.update({row["LogicalResourceId"]: row for row in page["StackResourceDrifts"]})
        if not page.get("NextToken"):
            break
        more = {"NextToken": page["NextToken"]}
    states = {k: v["StackResourceDriftStatus"] for k, v in rows.items()}
    assert states == {"Patched": "MODIFIED", "Steady": "IN_SYNC"}, f"per-resource drift was {states!r}"
    diffs = [(d["PropertyPath"], d["ExpectedValue"], d["ActualValue"], d["DifferenceType"])
             for d in rows["Patched"]["PropertyDifferences"]]
    assert diffs == [("/VisibilityTimeout", "30", "45", "NOT_EQUAL")], f"the drift should name the patch, got {diffs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
