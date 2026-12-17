"""deploy-ec2-resource-types-omitting-the-security-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-resource-types-omitting-the-security-group-rejected"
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
_GROUP_ID = re.compile(r"sg-[0-9a-f]{8,17}")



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


def _template(label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.85.0.0/16", "Tags": [{"Key": "net-label", "Value": label}]}},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "resource type allowlist", "VpcId": {"Ref": "Net"}}},
        },
        "Outputs": {"NetRef": {"Value": {"Ref": "Net"}},
                    "GuardId": {"Value": {"Fn::GetAtt": ["Guard", "GroupId"]}}},
    })


def _assert_ids(out):
    """Assert the stack's Outputs carry a VPC id and a security group id."""
    assert _VPC_ID.fullmatch(out["NetRef"]), f"VPC Ref is not a VPC id: {out['NetRef']!r}"
    assert _GROUP_ID.fullmatch(out["GuardId"]), f"GroupId is not a group id: {out['GuardId']!r}"


def _vpcs_labelled(ec2, label):
    return sorted(v["VpcId"] for v in paginate(
        ec2, "describe_vpcs", "Vpcs", Filters=[{"Name": "tag:net-label", "Values": [label]}]))


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack whose ResourceTypes names the VPC but not the template's security group is
    refused with ValidationError and creates no VPC; naming both types deploys both.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    good = ctx.unique_name("sim2real-xsvc-rtypes-ok-")
    bad = ctx.unique_name("sim2real-xsvc-rtypes-no-")

    # Positive control: the same template with every type it declares allowed.
    full = ["AWS::EC2::VPC", "AWS::EC2::SecurityGroup"]
    good_id = create_stack(ctx, cf, good, _template(good), ResourceTypes=full)
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    out = stack_outputs(cf, good_id)
    _assert_ids(out)
    listed = until(lambda: _vpcs_labelled(ec2, good), bool)
    assert listed == [out["NetRef"]], f"EC2 lists {listed!r} for Ref {out['NetRef']!r}"
    group = ec2.describe_security_groups(GroupIds=[out["GuardId"]])["SecurityGroups"][0]
    assert group["VpcId"] == out["NetRef"], f"group sits in {group['VpcId']!r}"

    # One break: the allowlist omits AWS::EC2::SecurityGroup.
    allowed = ["AWS::EC2::VPC"]
    refused = ("ValidationError",
               "Resource type AWS::EC2::SecurityGroup is not allowed by parameter ResourceTypes "
               f"[{', '.join(allowed)}]")
    _expect_error(lambda: create_stack(ctx, cf, bad, _template(bad), ResourceTypes=allowed),
                  *refused)
    absent = ("ValidationError", f"Stack with id {bad} does not exist")
    _expect_error(lambda: cf.describe_stacks(StackName=bad), *absent)
    assert _vpcs_labelled(ec2, bad) == [], "the refused stack's VPC exists in EC2"

    # The identical request with the omitted type added is accepted.
    bad_id = create_stack(ctx, cf, bad, _template(bad), ResourceTypes=full)
    status = wait_stack(cf, bad_id)
    assert status == "CREATE_COMPLETE", f"stack with the full allowlist ended {status!r}"
    retried = stack_outputs(cf, bad_id)
    _assert_ids(retried)
    listed = until(lambda: _vpcs_labelled(ec2, bad), bool)
    assert listed == [retried["NetRef"]], f"EC2 lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
