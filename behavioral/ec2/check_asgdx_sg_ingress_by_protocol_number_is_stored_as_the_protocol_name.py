"""asgdx-sg-ingress-by-protocol-number-is-stored-as-the-protocol-name."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asgdx-sg-ingress-by-protocol-number-is-stored-as-the-protocol-name"
GROUP = "environment-fidelity"
SERVICES = ['ec2']

#: A documentation range: the rule is the subject, nothing is reachable through it.
_CIDR = "198.51.100.0/24"


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ingress rule authorized with IpProtocol "6" is stored as "tcp" in both read views, so the same
    rule written by name is refused as a duplicate and revoking it by name removes it: tooling that
    writes protocol numbers and tooling that writes names must converge on one rule.
    """
    ec2 = ctx.client("ec2")
    tok = ctx.unique_name("sim2real-asgdx-proto-")
    vpc = _vpc(ctx, tok)
    sg = _bare_sg(ctx, vpc, tok)
    assert _sg(ec2, sg)["IpPermissions"] == [], (
        f"a group created without ingress must start with none, got {_sg(ec2, sg)['IpPermissions']!r}"
    )

    by_number = [{"IpProtocol": "6", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": _CIDR}]}]
    by_name = [{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80, "IpRanges": [{"CidrIp": _CIDR}]}]
    granted = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=by_number)
    assert granted["Return"] is True, f"AuthorizeSecurityGroupIngress with protocol 6 returned {granted!r}"

    perms = [(p["IpProtocol"], p.get("FromPort"), p.get("ToPort"), [r["CidrIp"] for r in p["IpRanges"]])
             for p in _sg(ec2, sg)["IpPermissions"]]
    assert perms == [("tcp", 80, 80, [_CIDR])], (
        f"DescribeSecurityGroups must report protocol 6 as 'tcp' 80-80 from {_CIDR}, got {perms!r}"
    )
    assert _ingress_rules(ec2, sg) == [("tcp", 80, 80, _CIDR)], (
        f"DescribeSecurityGroupRules must report protocol 6 as 'tcp', got {_ingress_rules(ec2, sg)!r}"
    )

    # The same rule written by name is the stored rule, not a second one.
    got = _error(lambda: ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=by_name))
    expected = ("InvalidPermission.Duplicate",
                f'the specified rule "peer: {_CIDR}, TCP, from port: 80, to port: 80, ALLOW" already exists')
    assert got == expected, f"re-authorizing the rule by name must be {expected!r}, got {got!r}"
    assert _ingress_rules(ec2, sg) == [("tcp", 80, 80, _CIDR)], (
        f"the refused duplicate must leave exactly the one rule, got {_ingress_rules(ec2, sg)!r}"
    )

    revoked = ec2.revoke_security_group_ingress(GroupId=sg, IpPermissions=by_name)
    assert revoked["Return"] is True, f"revoking the protocol-6 rule by name returned {revoked!r}"
    assert _sg(ec2, sg)["IpPermissions"] == [], (
        f"revoking by name must remove the rule written by number, got {_sg(ec2, sg)['IpPermissions']!r}"
    )
    assert _ingress_rules(ec2, sg) == [], (
        f"DescribeSecurityGroupRules must agree the rule is gone, got {_ingress_rules(ec2, sg)!r}"
    )

    # Restore: with the rule gone, the identical by-name call that was refused now succeeds.
    again = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=by_name)
    assert again["Return"] is True, f"authorizing by name after the revoke returned {again!r}"
    assert _ingress_rules(ec2, sg) == [("tcp", 80, 80, _CIDR)], (
        f"the by-name rule must be stored once, got {_ingress_rules(ec2, sg)!r}"
    )


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _teardown(undo, *, gone=(), busy=(), budget_s=600.0):
    """A cleanup running undo(): not-found means gone, a draining dependency is retried, the rest raise."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code in busy and time.monotonic() < deadline:
                    time.sleep(10)
                    continue
                raise

    return run_undo


def _sg(ec2, sg: str) -> dict:
    groups = ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"]
    assert len(groups) == 1, f"DescribeSecurityGroups({sg}) returned {len(groups)} groups"
    return groups[0]


def _ingress_rules(ec2, sg: str) -> list:
    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]
    return [(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4"))
            for r in rules if not r["IsEgress"]]


def _tag_spec(resource_type: str, name: str) -> list[dict]:
    return [{"ResourceType": resource_type, "Tags": [{"Key": "Name", "Value": name},
                                                     {"Key": "sim2real", "Value": CHECK}]}]


def _vpc(ctx, tok: str) -> str:
    """A bare VPC to scope the group to; nothing here needs a subnet."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="172.25.0.0/16", TagSpecifications=_tag_spec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), gone=("InvalidVpcID.NotFound",),
                             busy=("DependencyViolation",)))
    deadline = time.monotonic() + 60
    while True:
        state = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"]
        if state == "available":
            return vpc
        assert time.monotonic() < deadline, f"vpc {vpc} still {state!r} after 60s"
        time.sleep(2)


def _bare_sg(ctx, vpc: str, name: str) -> str:
    """A security group created with no ingress rule."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(GroupName=name, Description="sim2real protocol number sg",
                                   VpcId=vpc, TagSpecifications=_tag_spec("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), gone=("InvalidGroup.NotFound",),
                             busy=("DependencyViolation",)))
    return sg


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
