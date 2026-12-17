"""deploy-ec2-network-types-getresource-by-stack-physical-id."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-network-types-getresource-by-stack-physical-id"
GROUP = "deploy"
SERVICES = ["cloudcontrol", "cloudformation"]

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


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.42.0.0/16"
_SUBNET_CIDR = "10.42.1.0/24"
_ROUTE_CIDR = "10.43.7.0/24"

# logical id -> (resource type, documented physical id shape)
_TYPES = {
    "Vpc": ("AWS::EC2::VPC", r"vpc-[0-9a-f]{8,17}"),
    "Subnet": ("AWS::EC2::Subnet", r"subnet-[0-9a-f]{8,17}"),
    "RouteTable": ("AWS::EC2::RouteTable", r"rtb-[0-9a-f]{8,17}"),
    "Route": ("AWS::EC2::Route", r"rtb-[0-9a-f]{8,17}\|10\.43\.7\.0/24"),
    "Group": ("AWS::EC2::SecurityGroup", r"sg-[0-9a-f]{8,17}"),
    "GroupIngress": ("AWS::EC2::SecurityGroupIngress", r"sgr-[0-9a-f]{8,17}"),
    "LaunchTemplate": ("AWS::EC2::LaunchTemplate", r"lt-[0-9a-f]{8,17}"),
}


def _template(lt_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": _SUBNET_CIDR,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            }},
            "RouteTable": {"Type": "AWS::EC2::RouteTable",
                           "Properties": {"VpcId": {"Ref": "Vpc"}}},
            "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "private ingress only", "VpcId": {"Ref": "Vpc"},
            }},
            "GroupIngress": {"Type": "AWS::EC2::SecurityGroupIngress", "Properties": {
                "GroupId": {"Fn::GetAtt": ["Group", "GroupId"]}, "IpProtocol": "tcp",
                "FromPort": 443, "ToPort": 443, "CidrIp": _VPC_CIDR,
            }},
            "Interface": {"Type": "AWS::EC2::NetworkInterface", "Properties": {
                "SubnetId": {"Ref": "Subnet"}, "GroupSet": [{"Ref": "Group"}],
            }},
            "Route": {"Type": "AWS::EC2::Route", "Properties": {
                "RouteTableId": {"Ref": "RouteTable"}, "DestinationCidrBlock": _ROUTE_CIDR,
                "NetworkInterfaceId": {"Ref": "Interface"},
            }},
            "LaunchTemplate": {"Type": "AWS::EC2::LaunchTemplate", "Properties": {
                "LaunchTemplateName": lt_name,
                "LaunchTemplateData": {"InstanceType": "t3.micro"},
            }},
        },
        "Outputs": {
            "VpcId": {"Value": {"Ref": "Vpc"}},
            "SubnetId": {"Value": {"Ref": "Subnet"}},
            "RouteTableId": {"Value": {"Ref": "RouteTable"}},
            "InterfaceId": {"Value": {"Ref": "Interface"}},
            "GroupId": {"Value": {"Fn::GetAtt": ["Group", "GroupId"]}},
            "LaunchTemplateId": {"Value": {"Ref": "LaunchTemplate"}},
        },
    })


def _get(cc, type_name, identifier):
    """``("returned", identifier, properties)`` or ``(code, message, None)`` from GetResource."""
    try:
        desc = cc.get_resource(TypeName=type_name, Identifier=identifier)["ResourceDescription"]
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), None
    return "returned", desc["Identifier"], json.loads(desc["Properties"])


def _returned(cc, type_name, identifier):
    """GetResource's ``(Identifier, Properties)``; a refusal fails naming its code and message."""
    code, detail, props = _get(cc, type_name, identifier)
    assert code == "returned", f"GetResource {type_name} refused: {code!r} {detail!r}"
    return detail, props


def _gone(cc, type_name, identifier, timeout_s):
    """Poll GetResource every 2 s until it refuses; return ``(code, message)``."""
    deadline = time.monotonic() + timeout_s
    while True:
        code, detail, _ = _get(cc, type_name, identifier)
        if code != "returned":
            return code, detail
        if time.monotonic() > deadline:
            raise AssertionError(f"{type_name} still returned {timeout_s:.0f}s after delete")
        time.sleep(2)


def _stack_tags(stack_id, stack, logical):
    return {
        "aws:cloudformation:stack-id": stack_id, "aws:cloudformation:stack-name": stack,
        "aws:cloudformation:logical-id": logical, "sim2real": stack,
    }


def _tags(props):
    return {t["Key"]: t["Value"] for t in props.get("Tags", [])}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """EC2 network types a stack created answer Cloud Control GetResource by their physical id.

    Each read carries the template's values; a Route's physical id is its rtb|cidr compound id.
    """
    cf = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")
    stack = ctx.unique_name("sim2real-xsvc-ccnet-")
    lt_name = ctx.unique_name("sim2real-xsvc-ccnet-lt-")
    budget = max(120.0, min(900.0, (ctx.time_left() or 900.0) - 300.0))

    stack_id = create_stack(ctx, cf, stack, _template(lt_name))
    status = wait_stack(cf, stack_id, timeout_s=budget)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    pid = {}
    for logical, (_, shape) in _TYPES.items():
        pid[logical] = cf.describe_stack_resource(
            StackName=stack_id, LogicalResourceId=logical
        )["StackResourceDetail"]["PhysicalResourceId"]
        assert re.fullmatch(shape, pid[logical]), (
            f"{logical} physical id does not match {shape!r}: {pid[logical]!r}"
        )
    vpc, rtb, group = out["VpcId"], out["RouteTableId"], out["GroupId"]
    assert (pid["Vpc"], pid["RouteTable"], pid["Group"]) == (vpc, rtb, group), (
        f"physical ids {pid!r} differ from the stack outputs {out!r}"
    )
    assert pid["Route"] == f"{rtb}|{_ROUTE_CIDR}", f"Route physical id {pid['Route']!r}"

    got = {}
    for logical, (type_name, _) in _TYPES.items():
        ident, got[logical] = _returned(cc, type_name, pid[logical])
        assert ident == pid[logical], f"{type_name} Identifier {ident!r} != {pid[logical]!r}"

    p = got["Vpc"]
    assert (p["VpcId"], p["CidrBlock"]) == (vpc, _VPC_CIDR), f"VPC reads {p!r}"
    assert _tags(p) == _stack_tags(stack_id, stack, "Vpc"), f"VPC tags {_tags(p)!r}"
    p = got["Subnet"]
    assert (p["SubnetId"], p["VpcId"], p["CidrBlock"], p["MapPublicIpOnLaunch"]) == (
        out["SubnetId"], vpc, _SUBNET_CIDR, False), f"subnet reads {p!r}"
    assert p["AvailabilityZone"].startswith(ctx.region), f"subnet zone {p['AvailabilityZone']!r}"
    p = got["RouteTable"]
    assert (p["RouteTableId"], p["VpcId"]) == (rtb, vpc), f"route table reads {p!r}"
    assert _tags(p) == _stack_tags(stack_id, stack, "RouteTable"), f"tags {_tags(p)!r}"
    p = got["Route"]
    want = {"RouteTableId": rtb, "CidrBlock": _ROUTE_CIDR, "DestinationCidrBlock": _ROUTE_CIDR,
            "NetworkInterfaceId": out["InterfaceId"]}
    assert p == want, f"route reads {p!r}, expected {want!r}"
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", out["InterfaceId"]), f"ENI {out['InterfaceId']!r}"
    rule = {"CidrIp": _VPC_CIDR, "FromPort": 443, "ToPort": 443, "IpProtocol": "tcp"}
    p = got["Group"]
    assert (p["Id"], p["GroupId"], p["VpcId"], p["GroupDescription"]) == (
        group, group, vpc, "private ingress only"), f"security group reads {p!r}"
    # The standalone ingress rule is part of the group's own ingress list.
    assert p["SecurityGroupIngress"] == [rule], f"group ingress {p['SecurityGroupIngress']!r}"
    p = got["GroupIngress"]
    assert {k: p.get(k) for k in rule} == rule, f"ingress rule reads {p!r}"
    assert (p["Id"], p["GroupId"]) == (pid["GroupIngress"], group), f"ingress ids {p!r}"
    p = got["LaunchTemplate"]
    # LaunchTemplateData is write-only in the type schema, so the read omits it.
    want = {"LaunchTemplateName": lt_name, "LaunchTemplateId": out["LaunchTemplateId"],
            "LatestVersionNumber": "1", "DefaultVersionNumber": "1"}
    assert p == want, f"launch template reads {p!r}, expected {want!r}"

    # The compound identifier is also accepted as JSON, in any member order.
    as_json = json.dumps({"CidrBlock": _ROUTE_CIDR, "RouteTableId": rtb})
    ident, p = _returned(cc, "AWS::EC2::Route", as_json)
    assert (ident, p) == (pid["Route"], got["Route"]), f"JSON id reads {ident!r} {p!r}"

    delete_stack(cf, stack_id)
    wait_s = max(30.0, min(120.0, (ctx.time_left() or 900.0) - 60.0))
    code, message = _gone(cc, "AWS::EC2::VPC", vpc, wait_s)
    assert code == "ResourceNotFoundException", f"deleted VPC answers {code!r} {message!r}"
    for fragment in ("HandlerErrorCode: NotFound", "does not exist"):
        assert fragment in message, f"deleted VPC message lacks {fragment!r}: {message!r}"
    # A deleted Route reads absent: GetResource stops returning it (its refusal code is not graded).
    _gone(cc, "AWS::EC2::Route", pid["Route"], wait_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
