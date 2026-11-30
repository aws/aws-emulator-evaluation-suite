"""tgwc-duplicate-cache-port-ingress-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tgwc-duplicate-cache-port-ingress-rejected"
GROUP = "security-group-rules"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-authorizing an identical tcp/11211 ingress rule is rejected with the exact duplicate
    message and the rule count is unchanged; a distinct CIDR on the same port is still accepted,
    so the duplicate check keys on the full permission tuple, not just the port.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-tgwc-dup-")
    vpc = _vpc(ctx, ec2, "10.137.0.0/24", tag)
    sg = ec2.create_security_group(GroupName=tag, Description="SecurityGroup for ElastiCache",
                                   VpcId=vpc, TagSpecifications=_name(tag, "security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    perm = {"IpProtocol": "tcp", "FromPort": 11211, "ToPort": 11211,
            "IpRanges": [{"CidrIp": "10.131.0.0/16"}]}
    first = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[perm])
    assert first["Return"] is True, f"the first grant was refused: {first!r}"

    code, message = _error(lambda: ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[perm]))
    assert code == "InvalidPermission.Duplicate", f"a duplicate grant answered {code!r}: {message!r}"
    expected = ('the specified rule "peer: 10.131.0.0/16, TCP, from port: 11211, to port: 11211, '
                'ALLOW" already exists')
    assert message == expected, f"duplicate-grant message was {message!r}, expected {expected!r}"
    rules = [r for r in ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"] if not r["IsEgress"]]
    assert [r["CidrIpv4"] for r in rules] == ["10.131.0.0/16"], f"ingress after the duplicate: {rules!r}"

    # Positive control: the same port from a different CIDR is a distinct rule.
    other = dict(perm, IpRanges=[{"CidrIp": "10.137.0.0/24"}])
    ok = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[other])
    assert ok["Return"] is True, f"a distinct CIDR on the same port was refused: {ok!r}"
    rules = [r for r in ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"] if not r["IsEgress"]]
    assert sorted(r["CidrIpv4"] for r in rules) == ["10.131.0.0/16", "10.137.0.0/24"], f"{rules!r}"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own not-found
    codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
