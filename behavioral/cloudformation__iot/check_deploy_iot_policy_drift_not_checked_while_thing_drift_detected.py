"""deploy-iot-policy-drift-not-checked-while-thing-drift-detected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-policy-drift-not-checked-while-thing-drift-detected"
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


def _document(action: str, resource: str) -> dict:
    return {"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}


def _template(policy_name: str, thing_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "DevicePolicy": {"Type": "AWS::IoT::Policy", "Properties": {
                "PolicyName": policy_name,
                "PolicyDocument": _document(
                    "iot:Connect",
                    {"Fn::Sub": "arn:${AWS::Partition}:iot:${AWS::Region}:${AWS::AccountId}"
                                ":client/" + thing_name}),
            }},
            "Device": {"Type": "AWS::IoT::Thing", "Properties": {
                "ThingName": thing_name,
                "AttributePayload": {"Attributes": {"firmware": "1.0"}},
            }},
        },
    })


def _drop_extra_versions(iot, policy_name: str) -> None:
    """Delete every non-default version so the stack's DeletePolicy is not blocked by them."""
    try:
        versions = iot.list_policy_versions(policyName=policy_name)["policyVersions"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for v in versions:
        if not v["isDefaultVersion"]:
            iot.delete_policy_version(policyName=policy_name, policyVersionId=v["versionId"])


def _detect(cf, stack_id: str, budget_s: float = 240.0) -> dict:
    """Run stack drift detection and poll its status until it leaves DETECTION_IN_PROGRESS."""
    detection = cf.detect_stack_drift(StackName=stack_id)["StackDriftDetectionId"]
    deadline = time.monotonic() + budget_s
    while True:
        st = cf.describe_stack_drift_detection_status(StackDriftDetectionId=detection)
        if st["DetectionStatus"] != "DETECTION_IN_PROGRESS":
            return st
        if time.monotonic() > deadline:
            raise AssertionError(f"drift detection still in progress after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Stack drift detection skips an AWS::IoT::Policy changed out of band: it stays NOT_CHECKED
    and is absent from the drift results, while the stack's IoT thing reports its changed attribute.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-xsvc-iotdrift-")
    policy_name = ctx.unique_name("sim2real-xsvc-iotdrift-p-")
    thing_name = ctx.unique_name("sim2real-xsvc-iotdrift-t-")

    stack_id = create_stack(ctx, cf, stack, _template(policy_name, thing_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    # Runs before the stack delete (LIFO): the out-of-band version would block DeletePolicy.
    ctx.on_cleanup(lambda: _drop_extra_versions(iot, policy_name))

    partition = stack_id.split(":")[1]
    client_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:client/{thing_name}"
    policy = iot.get_policy(policyName=policy_name)
    assert json.loads(policy["policyDocument"]) == _document("iot:Connect", client_arn), (
        f"IoT reads the deployed policy document as {policy['policyDocument']!r}"
    )
    deployed = iot.describe_thing(thingName=thing_name)["attributes"]
    assert deployed == {"firmware": "1.0"}, f"IoT reads the deployed thing as {deployed!r}"

    # Out-of-band edits to both resources: a new default policy version and a thing attribute.
    iot.create_policy_version(
        policyName=policy_name, setAsDefault=True,
        policyDocument=json.dumps(_document("iot:Publish", client_arn)),
    )
    iot.update_thing(thingName=thing_name, attributePayload={"attributes": {"firmware": "2.0"}})
    live = json.loads(iot.get_policy(policyName=policy_name)["policyDocument"])
    assert live == _document("iot:Publish", client_arn), f"IoT reads the new default as {live!r}"

    result = _detect(cf, stack_id)
    assert (result["DetectionStatus"], result["StackDriftStatus"]) == (
        "DETECTION_COMPLETE", "DRIFTED"), f"drift detection ended {result!r}"

    drifts, kw = [], {"StackName": stack_id}
    while True:
        page = cf.describe_stack_resource_drifts(**kw)
        drifts.extend(page["StackResourceDrifts"])
        if not page.get("NextToken"):
            break
        kw["NextToken"] = page["NextToken"]
    rows = sorted((d["LogicalResourceId"], d["ResourceType"], d["StackResourceDriftStatus"])
                  for d in drifts)
    assert rows == [("Device", "AWS::IoT::Thing", "MODIFIED")], (
        f"drift results list {rows!r}"
    )
    diffs = [(p["PropertyPath"], p["ExpectedValue"], p["ActualValue"], p["DifferenceType"])
             for p in drifts[0]["PropertyDifferences"]]
    assert diffs == [("/AttributePayload/Attributes/firmware", "1.0", "2.0", "NOT_EQUAL")], (
        f"thing property differences {diffs!r}"
    )

    status_by_id = {
        r["LogicalResourceId"]: r["DriftInformation"]["StackResourceDriftStatus"]
        for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    assert status_by_id == {"DevicePolicy": "NOT_CHECKED", "Device": "MODIFIED"}, (
        f"stack resources carry drift statuses {status_by_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
