"""deploy-instance-type-change-keeps-instance-id-and-elastic-ip-association."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-instance-type-change-keeps-instance-id-and-elastic-ip-association"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_AMI_REF = "{{resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64}}"
_SMALL, _LARGER = "t3.micro", "t3.small"


def _template(tag_value):
    tags_ = [{"Key": "sim2real", "Value": tag_value}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "Zone": {"Type": "String"},
            "Size": {"Type": "String"},
        },
        "Resources": {
            "Network": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.72.0.0/24"}},
            "Gateway": {"Type": "AWS::EC2::InternetGateway"},
            "Attach": {"Type": "AWS::EC2::VPCGatewayAttachment", "Properties": {
                "VpcId": {"Ref": "Network"}, "InternetGatewayId": {"Ref": "Gateway"},
            }},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Network"}, "CidrBlock": "10.72.0.0/26",
                "AvailabilityZone": {"Ref": "Zone"},
            }},
            # No ingress rule: nothing reaches the instance through its public address.
            "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real instance without ingress",
                "VpcId": {"Ref": "Network"},
            }},
            "Server": {"Type": "AWS::EC2::Instance", "Properties": {
                "ImageId": _AMI_REF,
                "InstanceType": {"Ref": "Size"},
                "SubnetId": {"Ref": "Subnet"},
                "SecurityGroupIds": [{"Ref": "Group"}],
                "Tags": tags_,
            }},
            "Address": {"Type": "AWS::EC2::EIP", "DependsOn": "Attach", "Properties": {
                "Domain": "vpc", "InstanceId": {"Ref": "Server"}, "Tags": tags_,
            }},
        },
        "Outputs": {
            "ServerId": {"Value": {"Ref": "Server"}},
            "PublicIp": {"Value": {"Ref": "Address"}},
            "AllocationId": {"Value": {"Fn::GetAtt": ["Address", "AllocationId"]}},
        },
    })


def _zone_for(ec2, *types):
    """An available zone offering every instance type in ``types``."""
    offered = None
    for want in types:
        rows = paginate(ec2, "describe_instance_type_offerings", "InstanceTypeOfferings",
                        LocationType="availability-zone",
                        Filters=[{"Name": "instance-type", "Values": [want]}])
        zones = {o["Location"] for o in rows}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {types!r}; offered {sorted(offered)!r}"
    return usable[0]


def _binding(ec2, allocation_id):
    """(public ip, instance id) of the allocation, and the instance's (type, state, public ip)."""
    addr = ec2.describe_addresses(AllocationIds=[allocation_id])["Addresses"][0]
    inst = ec2.describe_instances(InstanceIds=[addr["InstanceId"]])["Reservations"][0]
    inst = inst["Instances"][0]
    return ((addr["PublicIp"], addr["InstanceId"]),
            (inst["InstanceType"], inst["State"]["Name"], inst.get("PublicIpAddress")))


def _instance_state(ec2, instance_id):
    rows = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return rows[0]["Instances"][0]["State"]["Name"]


def _budget(ctx, own_s):
    left = ctx.time_left()
    return own_s if left is None else max(5.0, min(own_s, left - 120.0))


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an EBS-backed instance's InstanceType through a stack update keeps its instance id,
    and CloudFormation updates the Elastic IP so the same address is bound to it again.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/updating.stacks.walkthrough.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-xsvc-cfneip-")
    zone = _zone_for(ec2, _SMALL, _LARGER)

    def params(size):
        return [{"ParameterKey": "Zone", "ParameterValue": zone},
                {"ParameterKey": "Size", "ParameterValue": size}]

    stack_id = create_stack(ctx, cf, stack, _template(stack), Parameters=params(_SMALL))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 600.0))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    server, ip, allocation = out["ServerId"], out["PublicIp"], out["AllocationId"]
    before = until(lambda: _binding(ec2, allocation), lambda b: b[1][2] == ip)
    assert before == ((ip, server), (_SMALL, "running", ip)), f"after create {before!r}"

    cf.update_stack(StackName=stack_id, UsePreviousTemplate=True, Parameters=params(_LARGER))
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 900.0))
    events = stack_events(cf, stack_id)
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    update_rows = decisive_rows(events[starts[-1]:], "Server", "Address")
    assert status == "UPDATE_COMPLETE", f"type change ended {status!r}: {update_rows!r}"
    assert out == stack_outputs(cf, stack_id), "the type change replaced the instance or address"
    assert is_subsequence([("Server", "UPDATE_COMPLETE"), ("Address", "UPDATE_COMPLETE")],
                          update_rows), f"update rows for the instance and address {update_rows!r}"
    after = until(lambda: _binding(ec2, allocation), lambda b: b[1][1:] == ("running", ip))
    assert after == ((ip, server), (_LARGER, "running", ip)), f"after the type change {after!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: ec2.describe_addresses(AllocationIds=[allocation]))
    want = ("InvalidAllocationID.NotFound", f"The allocation ID '{allocation}' does not exist")
    got = _refusal(lambda: ec2.describe_addresses(AllocationIds=[allocation]))
    assert got == want, f"after the stack delete DescribeAddresses answered {got!r}"
    state = until(lambda: _instance_state(ec2, server), lambda s: s == "terminated")
    assert state == "terminated", f"instance after stack delete is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
