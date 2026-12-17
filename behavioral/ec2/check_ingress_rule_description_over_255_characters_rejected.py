"""ingress-rule-description-over-255-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ingress-rule-description-over-255-characters-rejected"
GROUP = "security-group-rules"
SERVICES = ["ec2"]

_LIMIT = 255


def _shaped(value, prefix, what):
    """``value`` when it is ``prefix`` followed by 17 hex digits, the form EC2 issues for ``what``."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{17}}", value or ""), (
        f"{what} is {len(value or '')} characters, not {prefix}- and 17 hex digits"
    )
    return value


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _ingress(ec2, group_id):
    out = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        out.extend(r for r in page["SecurityGroupRules"] if not r["IsEgress"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A per-range rule Description one character over 255 is refused and adds no rule, while the
    same request with exactly 255 characters adds the rule with the full description.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpRange.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-sgdesclen-")

    def tagged(kind):
        return [{"ResourceType": kind,
                 "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.84.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    _shaped(vpc_id, "vpc", "the CreateVpc VpcId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=label, Description="description length bound", VpcId=vpc_id,
        TagSpecifications=tagged("security-group"),
    )["GroupId"]
    _shaped(group_id, "sg", "the CreateSecurityGroup GroupId")
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))

    cidr = "192.0.2.0/24"

    def permission(text):
        return [{"IpProtocol": "tcp", "FromPort": 9443, "ToPort": 9443,
                 "IpRanges": [{"CidrIp": cidr, "Description": text}]}]

    too_long = "d" * (_LIMIT + 1)
    got = _refusal(lambda: ec2.authorize_security_group_ingress(
        GroupId=group_id, IpPermissions=permission(too_long)))
    expected = (
        "InvalidParameterValue",
        f"Invalid rule description. Valid descriptions are strings less than {_LIMIT + 1} characters "
        f"from the following set:  a-zA-Z0-9. _-:/()#,@[]+=&;{{}}!$*",
    )
    assert got == expected, f"a {_LIMIT + 1}-character description gave {got!r}, expected {expected!r}"
    after_refusal = _ingress(ec2, group_id)
    assert after_refusal == [], f"the refused request still left ingress rules: {after_refusal!r}"

    at_limit = "d" * _LIMIT
    resp = ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permission(at_limit))
    created = resp.get("SecurityGroupRules", [])
    assert [(r.get("CidrIpv4"), r.get("Description")) for r in created] == [(cidr, at_limit)], (
        f"the {_LIMIT}-character request created {[(r.get('CidrIpv4'), len(r.get('Description', ''))) for r in created]!r}"
    )
    rule_id = _shaped(created[0].get("SecurityGroupRuleId"), "sgr", "the created SecurityGroupRuleId")

    deadline = time.monotonic() + 60
    while True:
        listed = {r["SecurityGroupRuleId"]: r.get("Description") for r in _ingress(ec2, group_id)}
        if rule_id in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"rule {rule_id!r} never appeared in DescribeSecurityGroupRules: {listed!r}")
        time.sleep(2)
    assert listed == {rule_id: at_limit}, (
        f"DescribeSecurityGroupRules holds {[(k, len(v or '')) for k, v in listed.items()]!r}, "
        f"expected only the {_LIMIT}-character rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
