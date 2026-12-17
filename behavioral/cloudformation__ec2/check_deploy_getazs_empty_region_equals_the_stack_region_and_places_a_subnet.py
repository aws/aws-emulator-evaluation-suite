"""deploy-getazs-empty-region-equals-the-stack-region-and-places-a-subnet."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-getazs-empty-region-equals-the-stack-region-and-places-a-subnet"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0
_VPC_ID = re.compile(r"vpc-[0-9a-f]{8,17}")
_SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")



def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]

def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks until the stack reaches a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)

def delete_stack(cf, stack_id):
    """Delete the stack and raise unless it reaches DELETE_COMPLETE within one deadline."""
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

def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` until ``done(result)`` and return the result; fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)

def delete_stack_named(cf, name, stack_id=None):
    """Delete the stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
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
    """CreateStack tagged with its own name, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]

def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}

def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]

def _expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``; ``undo`` an unexpected success."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _joined(region):
    return {"Fn::Join": [",", {"Fn::GetAZs": region}]}


def _template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Home": {"Type": "String"}},
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.87.0.0/16"}},
            "First": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Net"}, "CidrBlock": "10.87.1.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}}},
        },
        "Outputs": {
            "Blank": {"Value": _joined("")},
            "Pseudo": {"Value": _joined({"Ref": "AWS::Region"})},
            "Named": {"Value": _joined({"Ref": "Home"})},
            "NetRef": {"Value": {"Ref": "Net"}},
            "FirstRef": {"Value": {"Ref": "First"}},
        },
    })


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Fn::GetAZs with an empty region resolves to the same list as AWS::Region and the region's
    name, every entry a zone EC2 lists, and Fn::Select 0 of it places the subnet EC2 reads back.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/intrinsic-function-reference-getavailabilityzones.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-getazs-")

    stack_id = create_stack(ctx, cf, stack, _template(),
                            Parameters=[{"ParameterKey": "Home", "ParameterValue": ctx.region}])
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = stack_outputs(cf, stack_id)
    assert _VPC_ID.fullmatch(out["NetRef"]), f"VPC Ref is not a VPC id: {out['NetRef']!r}"
    assert _SUBNET_ID.fullmatch(out["FirstRef"]), f"subnet Ref {out['FirstRef']!r}"
    blank = out["Blank"].split(",")
    assert out["Pseudo"].split(",") == blank, f"GetAZs AWS::Region {out['Pseudo']!r} != {blank!r}"
    assert out["Named"].split(",") == blank, f"GetAZs {ctx.region!r} {out['Named']!r} != {blank!r}"
    zones = {z["ZoneName"] for z in ec2.describe_availability_zones()["AvailabilityZones"]}
    assert blank and set(blank) <= zones, f"GetAZs '' gave {blank!r}, EC2 zones {sorted(zones)!r}"
    assert len(set(blank)) == len(blank), f"GetAZs '' repeats a zone: {blank!r}"

    subnets = until(lambda: paginate(ec2, "describe_subnets", "Subnets", Filters=[
        {"Name": "vpc-id", "Values": [out["NetRef"]]}]), bool)
    got = [(s["SubnetId"], s["AvailabilityZone"]) for s in subnets]
    assert got == [(out["FirstRef"], blank[0])], (
        f"subnets of the VPC {got!r}, expected {[(out['FirstRef'], blank[0])]!r}")

    delete_stack(cf, stack_id)
    refused = ("InvalidSubnetID.NotFound", f"The subnet ID '{out['FirstRef']}' does not exist")
    _expect_error(lambda: ec2.describe_subnets(SubnetIds=[out["FirstRef"]]), *refused)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
