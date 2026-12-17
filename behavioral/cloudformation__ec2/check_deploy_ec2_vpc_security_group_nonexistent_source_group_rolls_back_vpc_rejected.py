"""deploy-ec2-vpc-security-group-nonexistent-source-group-rolls-back-vpc-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-vpc-security-group-nonexistent-source-group-rolls-back-vpc-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_STACK_ID = re.compile(
    r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[A-Za-z0-9-]+/[0-9a-f-]{36}$"
)
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{17}$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{17}$")
# Well-formed, and never allocated: EC2 ids are random hexadecimal.
_MISSING_GROUP = "sg-00000000000000000"
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def _budget_s(ctx, floor_s):
    """Seconds a wait may take: what the check has left less a margin, never below ``floor_s``."""
    left = ctx.time_left()
    return floor_s if left is None else max(floor_s, left - 30.0)


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal, timeout_s):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(ctx, cf, stack_id):
    """Delete by StackId and raise unless it reaches DELETE_COMPLETE; a second call is a no-op."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        wait_stack(cf, stack_id, _TERMINAL, _budget_s(ctx, 120.0))
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, _budget_s(ctx, 120.0))
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def create_stack(ctx, cf, name, template):
    """CreateStack tagged sim2real=<name>, with its delete registered before the call."""
    created = {}

    def undo():
        stack_id = created.get("StackId")
        if stack_id is not None:
            delete_stack(ctx, cf, stack_id)

    ctx.on_cleanup(undo)
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    assert _STACK_ID.match(created["StackId"]), f"StackId shape: {created['StackId']!r}"
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def physical_id(events, logical_id):
    """The PhysicalResourceId of the resource's CREATE_COMPLETE row."""
    rows = [e["PhysicalResourceId"] for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "CREATE_COMPLETE"]
    assert len(rows) == 1, f"expected one CREATE_COMPLETE row for {logical_id}, got {rows!r}"
    return rows[0]


def handler_reason(events, logical_id):
    """``(handler message, HandlerErrorCode)`` of the resource's one CREATE_FAILED row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == "CREATE_FAILED"]
    assert len(rows) == 1, f"expected one CREATE_FAILED row for {logical_id}, got {rows!r}"
    m = _HANDLER_REASON.match(rows[0] or "")
    assert m is not None, f"not a resource-handler failure reason: {rows[0]!r}"
    return m["message"], m["code"]


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return the settled result."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` is refused with; a success fails."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _template(tag, description, source):
    """A VPC with a peer group and a group admitting HTTPS from ``source``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": "10.87.0.0/16",
                "Tags": [{"Key": "sim2real", "Value": tag}],
            }},
            "Peer": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": f"{description} peer",
                "VpcId": {"Ref": "Vpc"},
                "Tags": [{"Key": "sim2real", "Value": tag}],
            }},
            "Guarded": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": description,
                "VpcId": {"Ref": "Vpc"},
                "SecurityGroupIngress": [{
                    "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                    "SourceSecurityGroupId": source,
                }],
                "Tags": [{"Key": "sim2real", "Value": tag}],
            }},
        },
    })


def _groups_described(ec2, description):
    return paginate(ec2, "describe_security_groups", "SecurityGroups",
                    Filters=[{"Name": "description", "Values": [description]}])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A stack group naming a nonexistent source group fails, and the rollback also deletes the VPC.

    The same template naming a peer group deploys with that pair; the refused one leaves no group.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")

    # Positive control: the same template, the source naming the stack's own peer group.
    good_name = ctx.unique_name("sim2real-sgsrc-good-")
    good_desc = ctx.unique_name("sim2real sgsrc good ")
    good_id = create_stack(ctx, cf, good_name,
                           _template(good_name, good_desc, {"Fn::GetAtt": ["Peer", "GroupId"]}))
    bad_name = ctx.unique_name("sim2real-sgsrc-bad-")
    bad_desc = ctx.unique_name("sim2real sgsrc bad ")
    bad_id = create_stack(ctx, cf, bad_name, _template(bad_name, bad_desc, _MISSING_GROUP))

    status = wait_stack(cf, good_id, _TERMINAL, _budget_s(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    good_events = stack_events(cf, good_id)
    peer_id = physical_id(good_events, "Peer")
    guarded_id = physical_id(good_events, "Guarded")
    good_vpc = physical_id(good_events, "Vpc")
    assert _SG_ID.match(peer_id) and _SG_ID.match(guarded_id), (
        f"group ids {peer_id!r}, {guarded_id!r} are not security group ids")
    assert _VPC_ID.match(good_vpc), f"VPC id {good_vpc!r} is not a VPC id"
    described = until(lambda: _groups_described(ec2, good_desc), lambda g: len(g) == 1)
    group = described[0]
    perms = [(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"),
              [pair["GroupId"] for pair in p.get("UserIdGroupPairs", [])])
             for p in group["IpPermissions"]]
    assert (group["GroupId"], group["VpcId"], perms) == (
        guarded_id, good_vpc, [("tcp", 443, 443, [peer_id])]), (
        f"control group reads {group['GroupId']!r} in {group['VpcId']!r} with {perms!r}")

    # The refused group: the stack rolls back cleanly, the VPC it had created deleted with it.
    status = wait_stack(cf, bad_id, _TERMINAL, _budget_s(ctx, 300.0))
    assert status == "ROLLBACK_COMPLETE", f"stack naming a missing source group ended {status!r}"
    events = stack_events(cf, bad_id)
    reason, handler_code = handler_reason(events, "Guarded")
    refusal = f"The security group '{_MISSING_GROUP}' does not exist (Service: Ec2, Status Code: "
    assert handler_code == "NotFound", f"CREATE_FAILED handler code {handler_code!r}: {reason!r}"
    assert reason.startswith(refusal) and reason.endswith(")"), (
        f"CREATE_FAILED reason {reason!r}, expected {refusal!r} + <request id> + ')'")
    bad_vpc = physical_id(events, "Vpc")
    assert _VPC_ID.match(bad_vpc), f"VPC id {bad_vpc!r} is not a VPC id"
    vpc_rows = [e["ResourceStatus"] for e in events
                if e["LogicalResourceId"] == "Vpc"
                and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    assert vpc_rows == ["CREATE_COMPLETE", "DELETE_COMPLETE"], f"VPC rows {vpc_rows!r}"

    leftover = until(lambda: _groups_described(ec2, bad_desc), lambda g: g == [])
    assert leftover == [], f"the refused group is still described: {leftover!r}"
    code, message = _refusal(lambda: ec2.describe_vpcs(VpcIds=[bad_vpc]))
    assert code == "InvalidVpcID.NotFound", f"DescribeVpcs of the rolled-back VPC: {code!r}"
    head, tail = "The vpc ID '", "' does not exist"
    assert message.startswith(head) and message.endswith(tail), (
        f"DescribeVpcs refusal {message!r}, expected {head!r} + <vpc id> + {tail!r}")
    assert message[len(head):len(message) - len(tail)] == bad_vpc, (
        f"DescribeVpcs refusal {message!r} names another VPC than {bad_vpc!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
