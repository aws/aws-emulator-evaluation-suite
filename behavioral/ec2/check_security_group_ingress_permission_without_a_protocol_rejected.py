"""security-group-ingress-permission-without-a-protocol-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-ingress-permission-without-a-protocol-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_VPC_CIDR = "10.94.0.0/16"
_CONTROL_SOURCE = "198.51.100.0/24"
_LATER_SOURCE = "203.0.113.0/24"
_NO_PROTOCOL = (
    "InvalidParameterValue",
    "Invalid value 'null' for protocol. VPC security group rules must specify protocols explicitly.",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ingress(ec2, group_id: str) -> set[tuple]:
    """The group's inbound rules as (protocol, from, to, cidr), paging through every result."""
    rules = set()
    pages = ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}])
    for page in pages:
        for rule in page["SecurityGroupRules"]:
            if not rule["IsEgress"]:
                rules.add((rule["IpProtocol"], rule["FromPort"], rule["ToPort"],
                           rule.get("CidrIpv4")))
    return rules


def _tcp(port: int, cidr: str) -> dict:
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": cidr}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupIngress refuses a permission that names no IP protocol, also beside a
    valid one in the same request, adding neither; the same permissions with tcp are accepted.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgproto-")
    labels = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"vpc id {vpc_id!r}"
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    group_id = ec2.create_security_group(
        GroupName=name, Description="ingress protocol validation", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"security group id {group_id!r}"

    granted = ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[_tcp(443, _CONTROL_SOURCE)])
    assert granted["Return"] is True, f"the control rule answered {granted!r}"
    control = {("tcp", 443, 443, _CONTROL_SOURCE)}
    assert _ingress(ec2, group_id) == control, (
        f"after the control rule the group's ingress is {_ingress(ec2, group_id)!r}"
    )

    bare = {"FromPort": 8443, "ToPort": 8443, "IpRanges": [{"CidrIp": _LATER_SOURCE}]}
    code, message = _refusal(lambda: ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[bare]))
    assert (code, message) == _NO_PROTOCOL, (
        f"a permission without IpProtocol answered {code!r} with {message!r}"
    )
    after = _ingress(ec2, group_id)
    assert after == control, f"the refused permission changed the ingress to {after!r}"

    code, message = _refusal(lambda: ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[_tcp(8080, _LATER_SOURCE), bare]))
    assert (code, message) == _NO_PROTOCOL, (
        f"a request whose second permission has no IpProtocol answered {code!r} with {message!r}"
    )
    after = _ingress(ec2, group_id)
    assert after == control, f"the refused request still added a rule: ingress is {after!r}"

    neighbour = ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=[_tcp(8080, _LATER_SOURCE), _tcp(8443, _LATER_SOURCE)])
    added = sorted((r["IpProtocol"], r["FromPort"], r.get("CidrIpv4"))
                   for r in neighbour["SecurityGroupRules"])
    assert added == [("tcp", 8080, _LATER_SOURCE), ("tcp", 8443, _LATER_SOURCE)], (
        f"the same permissions with tcp added {added!r}"
    )
    final = _ingress(ec2, group_id)
    assert final == control | {("tcp", 8080, 8080, _LATER_SOURCE), ("tcp", 8443, 8443, _LATER_SOURCE)}, (
        f"the group's final ingress is {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
