"""ec2mr-dvpc-isdefault-filter-partitions-the-region-vpcs."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-isdefault-filter-partitions-the-region-vpcs"
GROUP = "environment-fidelity"
SERVICES = ["ec2"]

# region-pinned: the scenario's three Regions. The claim is that each classifies its OWN VPCs and
# holds its OWN default id, distinct from the others' — a relationship across Regions, so the
# Region set itself is the subject under test.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """`isDefault` classifies each region's own VPCs: the run's network is in the false branch only.

    Each region lists at most one default, never another region's VPC, and no two regions share a
    default VPC id.
    """
    nets = {region: ctx.network(region).vpc_id for region in _REGIONS}
    assert len(set(nets.values())) == len(_REGIONS), (
        f"the run's networks in {list(_REGIONS)!r} share an id: {nets!r}"
    )
    defaults: dict[str, list[str]] = {}
    for region in _REGIONS:
        ec2 = ctx.client("ec2", region=region)
        net = nets[region]

        # The run's network is caller-created, so its own field is a strict False and the filter
        # classifies it into the false branch only. Scoped by id, so the answer is exact.
        body = ec2.describe_vpcs(VpcIds=[net])["Vpcs"]
        assert [(v["VpcId"], v["IsDefault"]) for v in body] == [(net, False)], (
            f"{region!r}: DescribeVpcs for the run's network {net!r} returned "
            f"{[(v['VpcId'], v.get('IsDefault')) for v in body]!r}, expected [({net!r}, False)]"
        )
        for value, want in (("false", [net]), ("true", [])):
            got = _classified(ec2, value, [net])
            assert got == want, (
                f"{region!r}: isDefault={value} scoped to the run's network {net!r} returned "
                f"{got!r}, expected {want!r} — the two branches must partition the VPC"
            )

        # Another region's network is never answered here, by either branch.
        others = sorted(v for r, v in nets.items() if r != region)
        for value in ("false", "true"):
            stray = _classified(ec2, value, others)
            assert stray == [], (
                f"{region!r}: isDefault={value} returned {stray!r} for the other regions' networks "
                f"{others!r}; VPCs are region-scoped"
            )

        # The default side, graded by membership: at most one per region, each reporting its own
        # IsDefault true, and never the run's network.
        listed = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
        assert all(v["IsDefault"] is True for v in listed), (
            f"{region!r}: isDefault=true listed VPCs whose own field is not True: "
            f"{[(v['VpcId'], v['IsDefault']) for v in listed]!r}"
        )
        defaults[region] = [v["VpcId"] for v in listed]
        assert len(defaults[region]) <= 1 and net not in defaults[region], (
            f"{region!r}: isDefault=true selected {defaults[region]!r}; a region holds at most one "
            f"default VPC, and the run's network {net!r} is not it"
        )

    seen = [vpc for ids in defaults.values() for vpc in ids]
    assert len(seen) == len(set(seen)), (
        f"the regions report default VPC ids {defaults!r}; each region has its own default VPC, "
        f"so a repeated id means the regional endpoints share one namespace"
    )


def _classified(ec2, value: str, vpc_ids: list[str]) -> list[str]:
    """The ids among `vpc_ids` this region lists under isDefault=`value`, sorted."""
    return sorted(v["VpcId"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": [value]},
                 {"Name": "vpc-id", "Values": vpc_ids}])["Vpcs"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
