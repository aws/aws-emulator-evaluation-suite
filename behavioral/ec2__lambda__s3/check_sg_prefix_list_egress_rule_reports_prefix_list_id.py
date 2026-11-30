"""sg-prefix-list-egress-rule-reports-prefix-list-id."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "sg-prefix-list-egress-rule-reports-prefix-list-id"
GROUP = "config-round-trip"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and printing [LEAK] for it would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn):
    """Run a teardown step, absorbing only the target's own not-found code; anything else raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        raise


def _vpc(ctx):
    """A bare VPC to scope the group to; nothing here needs a subnet."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="172.25.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": _tags_kv()}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _swallow(lambda: ec2.delete_vpc(VpcId=vpc)))
    deadline = time.monotonic() + 60
    while True:
        state = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"]
        if state == "available":
            return vpc
        assert time.monotonic() < deadline, f"vpc {vpc} still {state!r} after 60s"
        time.sleep(2)


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A prefix-list egress peer reads back as PrefixListId with no CidrIpv4 key, and a
    security-group peer reads back as ReferencedGroupInfo with no CidrIpv4 key — the describe
    API never flattens either peer kind to a CIDR.
    """
    ec2 = ctx.client("ec2")
    pls = ec2.describe_managed_prefix_lists(Filters=[
        {"Name": "prefix-list-name", "Values": [f"com.amazonaws.{ctx.region}.s3"]}])["PrefixLists"]
    assert len(pls) == 1, f"expected one S3 managed prefix list in {ctx.region}, got {pls!r}"
    pl_id = pls[0]["PrefixListId"]

    vpc = _vpc(ctx)
    sg = ec2.create_security_group(
        GroupName=_xname(ctx, "npt-sg"), VpcId=vpc,
        Description="Neptune cluster SG carve: Gremlin in, S3 out",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _tags_kv()}])["GroupId"]
    ctx.on_cleanup(lambda: _swallow(lambda: ec2.delete_security_group(GroupId=sg)))

    egress = ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "PrefixListIds": [{"PrefixListId": pl_id,
                           "Description": "Loader bootstrap to S3"}]}])["SecurityGroupRules"]
    assert len(egress) == 1, f"authorize_security_group_egress returned {egress!r}, expected 1 rule"
    rule_id = egress[0]["SecurityGroupRuleId"]

    ingress = ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 8182, "ToPort": 8182,
        "UserIdGroupPairs": [{"GroupId": sg,
                              "Description": "Bridge Lambda to Neptune"}]}])["SecurityGroupRules"]
    assert len(ingress) == 1, f"authorize_security_group_ingress returned {ingress!r}, expected 1"

    rules = {r["SecurityGroupRuleId"]: r for r in ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [sg]}])["SecurityGroupRules"]}
    got = rules.get(rule_id)
    assert got is not None, (
        f"describe_security_group_rules does not report the rule authorize returned "
        f"({rule_id!r}); it reported {sorted(rules)!r}"
    )
    assert got["PrefixListId"] == pl_id, (
        f"the egress rule's peer reads {got.get('PrefixListId')!r}, expected the prefix list "
        f"{pl_id!r} — the whole rule is {got!r}"
    )
    assert "CidrIpv4" not in got, (
        f"a prefix-list peer must NOT be reported as a CIDR: the rule carries CidrIpv4="
        f"{got.get('CidrIpv4')!r}, and a caller that resolves the peer by reading CidrIpv4 would "
        f"see a rule that does not exist. The whole rule is {got!r}"
    )
    assert got["IsEgress"] is True, f"the rule reads IsEgress={got['IsEgress']!r}, expected True"
    assert (got["FromPort"], got["ToPort"], got["IpProtocol"]) == (443, 443, "tcp"), (
        f"the rule's port range reads {(got['FromPort'], got['ToPort'], got['IpProtocol'])!r}, "
        f"expected (443, 443, 'tcp')"
    )
    assert got["Description"] == "Loader bootstrap to S3", (
        f"the rule description reads {got.get('Description')!r} — a per-peer Description is stored "
        f"on the RULE, not the group, and is the only place the loader's reason survives"
    )

    ref = rules.get(ingress[0]["SecurityGroupRuleId"])
    assert ref is not None, f"describe does not report the ingress rule: {sorted(rules)!r}"
    assert ref["ReferencedGroupInfo"]["GroupId"] == sg, (
        f"a security-group peer must be reported as ReferencedGroupInfo; the rule is {ref!r}"
    )
    assert "CidrIpv4" not in ref, (
        f"a security-group peer must not be flattened to a CIDR; the rule is {ref!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
