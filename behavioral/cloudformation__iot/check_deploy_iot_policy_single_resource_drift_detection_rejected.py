"""deploy-iot-policy-single-resource-drift-detection-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-policy-single-resource-drift-detection-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged with its unique name; the stack is deleted at cleanup."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----


def _template(policy_name: str, thing_name: str) -> str:
    statement = {"Effect": "Allow", "Action": "iot:Subscribe",
                 "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iot:${AWS::Region}:"
                                         "${AWS::AccountId}:topicfilter/" + thing_name + "/*"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "SensorPolicy": {"Type": "AWS::IoT::Policy", "Properties": {
                "PolicyName": policy_name,
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [statement]},
            }},
            "Sensor": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": thing_name,
                "AttributePayload": {"Attributes": {"zone": "north"}},
            }},
        },
    })


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected drift detection to be refused, but it ran: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DetectStackResourceDrift refuses a stack's AWS::IoT::Policy, a type drift detection does
    not support, and leaves it NOT_CHECKED, while the same call on the stack's IoT thing runs.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-xsvc-iotrdrift-")
    policy_name = ctx.unique_name("sim2real-xsvc-iotrdrift-p-")
    thing_name = ctx.unique_name("sim2real-xsvc-iotrdrift-t-")

    stack_id = create_stack(ctx, cf, stack, _template(policy_name, thing_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    physical = {r["LogicalResourceId"]: r["PhysicalResourceId"]
                for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]}
    names = [p["policyName"] for p in paginate(iot, "list_policies", "policies")]
    assert policy_name in names, f"IoT does not list the stack's policy among {len(names)}"
    assert physical["Sensor"] == thing_name, f"thing physical id {physical['Sensor']!r}"

    # Positive control: the same call on the thing in the same stack runs and finds it in sync.
    drift = cf.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Sensor")
    got = (drift["StackResourceDrift"]["ResourceType"],
           drift["StackResourceDrift"]["StackResourceDriftStatus"])
    assert got == ("AWS::IoT::Thing", "IN_SYNC"), f"thing drift detection returned {got!r}"

    got = _refusal(lambda: cf.detect_stack_resource_drift(
        StackName=stack_id, LogicalResourceId="SensorPolicy"))
    want = ("ValidationError", "Drift detection is not supported for ResourceType AWS::IoT::Policy")
    assert got == want, f"expected {want!r}, got {got!r}"

    status_by_id = {
        r["LogicalResourceId"]: r["DriftInformation"]["StackResourceDriftStatus"]
        for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    assert status_by_id == {"SensorPolicy": "NOT_CHECKED", "Sensor": "IN_SYNC"}, (
        f"stack resources carry drift statuses {status_by_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
