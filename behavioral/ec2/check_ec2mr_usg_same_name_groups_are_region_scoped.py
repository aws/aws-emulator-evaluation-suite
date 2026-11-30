"""ec2mr-usg-same-name-groups-are-region-scoped."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-usg-same-name-groups-are-region-scoped"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']

# Pinned, not derived from ctx.region: the claim under test is region attribution itself, so it
# takes three concrete regions to show a name does not leak between them.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


def _tagspec(kind: str) -> list[dict]:
    """Tag at create, in the same call: a tag is the only handle cleanup has on an EC2 resource."""
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": "ec2mr-usg"}]}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """One group name created in three regions yields three ids, each visible only in its region.

    A per-region enumeration must keep each region's groups separate: a merged view attributes a
    group to the wrong region, and a leaking view double-counts it.
    """
    clients = {r: ctx.client("ec2", region=r) for r in _REGIONS}

    name = ctx.unique_name("sim2real-usg-region-scoped-")
    created: dict[str, str] = {}

    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        vpc = ctx.network(region).vpc_id
        gid = ec2.create_security_group(
            GroupName=name, Description="region attribution probe", VpcId=vpc,
            TagSpecifications=_tagspec("security-group"),
        )["GroupId"]
        created[region] = gid
        ctx.on_cleanup(
            lambda c=ec2, g=gid: c.delete_security_group(GroupId=g)
        )

    # Three distinct ids for one name — the name is scoped to a VPC, so it is scoped to a region.
    assert len(set(created.values())) == 3, (
        f"the same group name produced ids {created!r} across {list(_REGIONS)!r}; expected three "
        f"distinct ids, one per region"
    )

    # Each region sees exactly its own group under that name, and neither of the other two.
    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        seen = sorted(
            g["GroupId"] for g in ec2.describe_security_groups(
                Filters=[{"Name": "group-name", "Values": [name]}]
            )["SecurityGroups"]
        )
        assert seen == [created[region]], (
            f"{region} resolved group name {name!r} to {seen!r}, expected exactly "
            f"[{created[region]!r}] — the other regions' ids "
            f"{sorted(set(created.values()) - {created[region]})!r} must not appear"
        )

    # And a per-region derived total is 1 in each region, never 3 in one. A merged inventory
    # reports the same three groups from whichever region it is asked.
    per_region = {
        region: len(ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [name]}]
        )["SecurityGroups"])
        for region, ec2 in clients.items()
    }
    assert per_region == {r: 1 for r in _REGIONS}, (
        f"per-region counts for {name!r} are {per_region!r}, expected exactly one per region — a "
        f"merged total of 3 in any single region is the failure this check exists for"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
