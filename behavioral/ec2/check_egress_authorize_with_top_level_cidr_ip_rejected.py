"""egress-authorize-with-top-level-cidr-ip-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "egress-authorize-with-top-level-cidr-ip-rejected"
GROUP = "security-group-egress"
SERVICES = ["ec2"]

_RANGE = "198.51.100.0/24"
_PORT = 8443


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _egress_to_range(ec2, group_id):
    """Egress rules of ``group_id`` whose destination is the documentation range."""
    rules = []
    for page in ec2.get_paginator("describe_security_group_rules").paginate(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    ):
        rules += [r for r in page["SecurityGroupRules"]
                  if r["IsEgress"] and r.get("CidrIpv4") == _RANGE]
    return rules


def _until(read, done, what, budget_s=60.0):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AuthorizeSecurityGroupEgress refuses the top-level CidrIp form and adds no rule, while the
    same destination sent as an IP permission is added as one egress rule.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupEgress.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-egcidr-")
    tag = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"expected a vpc- id, got {vpc_id!r}"

    group_id = ec2.create_security_group(
        GroupName=marker, Description="sim2real egress cidr form", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert group_id.startswith("sg-"), f"expected an sg- id, got {group_id!r}"

    got = _refused(lambda: ec2.authorize_security_group_egress(
        GroupId=group_id, IpProtocol="tcp", FromPort=_PORT, ToPort=_PORT, CidrIp=_RANGE,
    ))
    want = ("UnknownParameter", "The parameter CidrIp is not recognized")
    assert got == want, f"top-level CidrIp answered {got!r}, expected {want!r}"

    absent = _egress_to_range(ec2, group_id)
    assert absent == [], f"the refused request left egress rules to {_RANGE}: {absent!r}"

    added = ec2.authorize_security_group_egress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
                        "IpRanges": [{"CidrIp": _RANGE}]}],
    )
    assert added["Return"] is True, f"the IP-permission form answered Return={added['Return']!r}"
    rules = _until(lambda: _egress_to_range(ec2, group_id), lambda r: len(r) == 1,
                   f"one egress rule to {_RANGE}")
    rule = rules[0]
    seen = (rule["IpProtocol"], rule["FromPort"], rule["ToPort"])
    assert seen == ("tcp", _PORT, _PORT), f"egress rule reads {seen!r}, expected tcp {_PORT}-{_PORT}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
