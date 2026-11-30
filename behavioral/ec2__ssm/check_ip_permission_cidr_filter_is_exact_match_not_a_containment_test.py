"""ip-permission-cidr-filter-is-exact-match-not-a-containment-test."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ip-permission-cidr-filter-is-exact-match-not-a-containment-test"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The `ip-permission.cidr` filter matches a rule's CIDR by exact string equality, not by
    numeric containment: a 10.0.0.0/16 query excludes a 10.0.1.0/24 rule and vice versa, even
    though one CIDR is numerically a subset of the other.
    """
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc",
                            "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: ctx.client("ec2").delete_vpc(VpcId=vpc))

    gids: dict[str, str] = {}
    for kind, desc in (("noingress", "no ingress at all"),
                       ("subnetssh", "ssh from one subnet cidr only"),
                       ("vpcssh", "ssh from the whole vpc cidr")):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-scn-{kind}-"),
            Description=f"sim2real reference-architectures {desc}", VpcId=vpc,
            TagSpecifications=[{"ResourceType": "security-group",
                                "Tags": [{"Key": "sim2real", "Value": "reference-architectures"}]}],
        )["GroupId"]
        gids[kind] = gid
        ctx.on_cleanup(lambda g=gid: ctx.client("ec2").delete_security_group(GroupId=g))

    ec2.authorize_security_group_ingress(GroupId=gids["subnetssh"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "10.0.1.0/24", "Description": "Allow SSH from one subnet CIDR"}]}])
    ec2.authorize_security_group_ingress(GroupId=gids["vpcssh"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "10.0.0.0/16", "Description": "Allow SSH from VPC CIDR"}]}])

    mine = sorted(gids.values())
    # Cardinality FIRST: an empty candidate set would make every membership assertion below vacuous.
    unfiltered = _groups(ec2, group_ids=mine)
    assert sorted(g["GroupId"] for g in unfiltered) == mine, (
        f"the three groups this check created must all be describable; got "
        f"{sorted(g['GroupId'] for g in unfiltered)!r}, expected {mine!r}"
    )

    whole_vpc = _groups(ec2, group_ids=mine, filters=[
        {"Name": "ip-permission.cidr", "Values": ["10.0.0.0/16"]},
        {"Name": "ip-permission.from-port", "Values": ["22"]},
        {"Name": "ip-permission.to-port", "Values": ["22"]},
        {"Name": "ip-permission.protocol", "Values": ["tcp"]}])
    assert [g["GroupId"] for g in whole_vpc] == [gids["vpcssh"]], (
        f"the compound ip-permission filter must select ONLY the group open to 10.0.0.0/16 "
        f"({gids['vpcssh']!r}); got {[(g['GroupId'], g['GroupName']) for g in whole_vpc]!r}"
    )

    # The same predicate evaluated in Python over the unfiltered set: the two must agree.
    derived = sorted(g["GroupId"] for g in unfiltered
                     if any(p.get("IpProtocol") == "tcp" and p.get("FromPort") == 22
                            and p.get("ToPort") == 22
                            and any(r["CidrIp"] == "10.0.0.0/16" for r in p.get("IpRanges") or [])
                            for p in g["IpPermissions"]))
    assert derived == [gids["vpcssh"]], (
        f"evaluating the same predicate client-side must give the same answer as the server-side "
        f"filter; got {derived!r}"
    )

    # And the subnet-CIDR group must be selected by ITS cidr and only its cidr: the negative half
    # of the same filter.
    subnet_only = _groups(ec2, group_ids=mine, filters=[
        {"Name": "ip-permission.cidr", "Values": ["10.0.1.0/24"]},
        {"Name": "ip-permission.from-port", "Values": ["22"]}])
    assert [g["GroupId"] for g in subnet_only] == [gids["subnetssh"]], (
        f"the 10.0.1.0/24 cidr filter must select only the subnet-scoped SSH group; got "
        f"{[g['GroupId'] for g in subnet_only]!r}"
    )
    assert gids["subnetssh"] not in [g["GroupId"] for g in whole_vpc], (
        f"a group allowing 22 from 10.0.1.0/24 must NOT match a 10.0.0.0/16 cidr filter; treating "
        f"the filter as a prefix or a subset test is the failure this asserts against"
    )


# ----- helpers -----
def _groups(ec2, *, group_ids: list[str], filters: list[dict] | None = None) -> list[dict]:
    """Paginated, and bounded by GroupIds so only this check's groups enter the answer."""
    kwargs: dict = {"GroupIds": group_ids}
    if filters:
        kwargs["Filters"] = filters
    out: list[dict] = []
    for page in ec2.get_paginator("describe_security_groups").paginate(**kwargs):
        out.extend(page["SecurityGroups"])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
