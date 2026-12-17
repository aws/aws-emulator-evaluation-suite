"""deploy-security-group-egress-to-s3-managed-prefix-list-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-security-group-egress-to-s3-managed-prefix-list-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_GONE = frozenset({"DELETE_COMPLETE", "DELETE_FAILED"})
_VPC_CIDR = "10.73.0.0/16"
_RULE_NOTE = "https to the regional object store"
_PL_ID = re.compile(r"^pl-[0-9a-f]{8}([0-9a-f]{9})?$")
_SG_ID = re.compile(r"^sg-[0-9a-f]{8}([0-9a-f]{9})?$")
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{8}([0-9a-f]{9})?$")


def _window(ctx, cap_s):
    """A wait's length: ``cap_s`` bounded by the run's remaining time, never under 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _poll(ctx, read, ok, cap_s, what):
    """Read first, then every 2 s, until ``ok(value)``; fail naming the last value."""
    deadline = time.monotonic() + _window(ctx, cap_s)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r}")
        time.sleep(2)


def _status(cf, stack_id):
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _drop_stack(ctx, cf, stack_id):
    """Delete the stack by id and raise unless it reaches DELETE_COMPLETE."""
    if _status(cf, stack_id) == "DELETE_COMPLETE":
        return
    _poll(ctx, lambda: _status(cf, stack_id),
          lambda s: s in _SETTLED, 600.0, f"stack {stack_id} settling before delete")
    cf.delete_stack(StackName=stack_id)
    final = _poll(ctx, lambda: _status(cf, stack_id), lambda s: s in _GONE, 600.0,
                  f"stack {stack_id} deleting")
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {final!r}")


def _refused(fn, ident, code, template):
    """Assert ``fn()`` is refused with ``code`` and ``template``, ``ident`` masked as ``<id>``."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(ident, "<id>"))
        assert got == (code, template), f"expected {(code, template)!r}, got {got!r}"
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


def _s3_prefix_list(ec2):
    """The Region's S3 gateway service name and the AWS-managed prefix list published under it."""
    names, token = [], None
    while True:
        kw = {"Filters": [{"Name": "service-type", "Values": ["Gateway"]}]}
        if token:
            kw["NextToken"] = token
        page = ec2.describe_vpc_endpoint_services(**kw)
        names += [n for n in page.get("ServiceNames", []) if n.rsplit(".", 1)[-1] == "s3"]
        token = page.get("NextToken")
        if not token:
            break
    assert len(names) == 1, f"S3 gateway service names in this Region: {names!r}"
    lists = [p for page in ec2.get_paginator("describe_managed_prefix_lists").paginate(
        Filters=[{"Name": "prefix-list-name", "Values": names}]) for p in page["PrefixLists"]]
    assert [(p["PrefixListName"], p["OwnerId"]) for p in lists] == [(names[0], "AWS")], (
        f"prefix lists named {names[0]!r}: {lists!r}"
    )
    pl_id = lists[0]["PrefixListId"]
    assert _PL_ID.match(pl_id), f"managed prefix list id {pl_id!r} is not a pl- id"
    return pl_id


def _template(sg_tag):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"ObjectStoreList": {"Type": "String"}},
        "Resources": {
            "Net": {"Type": "AWS::EC2::VPC", "Properties": {
                "CidrBlock": _VPC_CIDR,
                "Tags": [{"Key": "sim2real-net", "Value": sg_tag}],
            }},
            "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real egress only to the S3 prefix list",
                "VpcId": {"Ref": "Net"},
                "SecurityGroupEgress": [{
                    "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                    "DestinationPrefixListId": {"Ref": "ObjectStoreList"},
                    "Description": _RULE_NOTE,
                }],
                "Tags": [{"Key": "sim2real-guard", "Value": sg_tag}],
            }},
        },
        "Outputs": {
            "NetRef": {"Value": {"Ref": "Net"}},
            "NetCidr": {"Value": {"Fn::GetAtt": ["Net", "CidrBlock"]}},
            "GuardRef": {"Value": {"Ref": "Guard"}},
            "GuardId": {"Value": {"Fn::GetAtt": ["Guard", "GroupId"]}},
            "GuardVpc": {"Value": {"Fn::GetAtt": ["Guard", "VpcId"]}},
        },
    })


def _own_groups(ec2, vpc_id):
    """GroupIds of the non-default groups in ``vpc_id``, from a paginated filtered describe."""
    return sorted(
        g["GroupId"]
        for page in ec2.get_paginator("describe_security_groups").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
        for g in page["SecurityGroups"] if g["GroupName"] != "default"
    )


def _tagged_vpcs(ec2, name):
    """(VpcId, CidrBlock) of every VPC carrying this stack's network tag."""
    return [(v["VpcId"], v["CidrBlock"])
            for page in ec2.get_paginator("describe_vpcs").paginate(
                Filters=[{"Name": "tag:sim2real-net", "Values": [name]}])
            for v in page["Vpcs"]]


def _user_tags(group):
    return {t["Key"]: t["Value"] for t in group.get("Tags", []) if not t["Key"].startswith("aws:")}


def _egress_rules(ec2, sg_id):
    return sorted(
        (r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("PrefixListId"),
         r.get("CidrIpv4"), r.get("CidrIpv6"), r.get("Description"))
        for page in ec2.get_paginator("describe_security_group_rules").paginate(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])
        for r in page["SecurityGroupRules"] if r["IsEgress"]
    )


@tags("axis:happy-path", "cap:c3", "cap:c5", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack whose security group egress names the Region's S3 managed prefix list completes.

    EC2 holds that one rule in place of the default allow-all rule; the stack delete removes both,
    and the deleted group then refuses a new egress rule.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ec2-securitygroup.md
    Reference: https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists-referencing.html
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    pl_id = _s3_prefix_list(ec2)

    name = ctx.unique_name("sim2real-xsvc-s3egress-")
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _drop_stack(ctx, cf, made["id"]))
    made["id"] = cf.create_stack(
        StackName=name, TemplateBody=_template(name),
        Parameters=[{"ParameterKey": "ObjectStoreList", "ParameterValue": pl_id}],
        Tags=[{"Key": "sim2real", "Value": name}],
    )["StackId"]
    stack_id = made["id"]
    status = _poll(ctx, lambda: _status(cf, stack_id), lambda s: s in _SETTLED, 600.0,
                   f"stack {name} creating")
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    sg_id, vpc_id = out["GuardRef"], out["NetRef"]
    assert _SG_ID.match(sg_id), f"security group Ref {sg_id!r} is not an sg- id"
    assert _VPC_ID.match(vpc_id), f"VPC Ref {vpc_id!r} is not a vpc- id"
    assert (out["GuardId"], out["GuardVpc"], out["NetCidr"]) == (sg_id, vpc_id, _VPC_CIDR), (
        f"GetAtt outputs {out!r}"
    )

    want_vpcs = [(vpc_id, _VPC_CIDR)]
    vpcs = _poll(ctx, lambda: _tagged_vpcs(ec2, name), lambda v: v == want_vpcs, 60.0,
                 f"VPCs tagged {name}")
    assert vpcs == want_vpcs, f"VPCs tagged for this stack: {vpcs!r}"
    groups = _poll(ctx, lambda: _own_groups(ec2, vpc_id), lambda g: g == [sg_id], 60.0,
                   f"non-default groups in {vpc_id}")
    assert groups == [sg_id], f"groups {groups!r}"

    want_tags = {"sim2real": name, "sim2real-guard": name}
    want_perm = [{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [],
        "Ipv6Ranges": [], "UserIdGroupPairs": [],
        "PrefixListIds": [{"PrefixListId": pl_id, "Description": _RULE_NOTE}],
    }]

    def _group_settled(g):
        return _user_tags(g) == want_tags and g["IpPermissionsEgress"] == want_perm

    group = _poll(ctx, lambda: ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0],
                  _group_settled, 60.0, f"group {sg_id} tags and egress")
    assert _user_tags(group) == want_tags, f"group tags {_user_tags(group)!r}"
    assert (group["VpcId"], group["Description"]) == (
        vpc_id, "sim2real egress only to the S3 prefix list"), f"group {group!r}"
    assert group["IpPermissionsEgress"] == want_perm, (
        f"egress permissions {group['IpPermissionsEgress']!r}, expected {want_perm!r}"
    )
    want_rules = [("tcp", 443, 443, pl_id, None, None, _RULE_NOTE)]
    rules = _poll(ctx, lambda: _egress_rules(ec2, sg_id), lambda r: r == want_rules, 60.0,
                  f"egress rules of {sg_id}")
    assert rules == want_rules, f"egress rules {rules!r}"

    _drop_stack(ctx, cf, stack_id)
    _poll(ctx, lambda: _own_groups(ec2, vpc_id), lambda g: g == [], 90.0,
          f"groups left in {vpc_id}")
    _refused(lambda: ec2.describe_security_groups(GroupIds=[sg_id]), sg_id,
             "InvalidGroup.NotFound", "The security group '<id>' does not exist")
    _refused(lambda: ec2.authorize_security_group_egress(
                 GroupId=sg_id,
                 IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                 "PrefixListIds": [{"PrefixListId": pl_id}]}]), sg_id,
             "InvalidGroup.NotFound", "The security group '<id>' does not exist")
    _refused(lambda: ec2.describe_vpcs(VpcIds=[vpc_id]), vpc_id,
             "InvalidVpcID.NotFound", "The vpc ID '<id>' does not exist")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
