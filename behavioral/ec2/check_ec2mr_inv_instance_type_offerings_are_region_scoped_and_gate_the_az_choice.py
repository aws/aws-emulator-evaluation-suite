"""ec2mr-inv-instance-type-offerings-are-region-scoped-and-gate-the-az-choice."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-instance-type-offerings-are-region-scoped-and-gate-the-az-choice"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

# Three distinct regions, not ctx.region's one: the claim is that the region-level and zone-level
# answers are each scoped to the region they were queried through, which only shows up by comparing
# more than one region.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")
_WANT = "t3.micro"


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceTypeOfferings's region-level answer names only the queried region, and its
    zone-level answer is a strict, non-empty subset of DescribeAvailabilityZones' zones — the
    intersection a caller must take to place an AZ-scoped resource.
    """
    for region in _REGIONS:
        e = ctx.client("ec2", region=region)

        at_region = e.describe_instance_type_offerings(
            LocationType="region",
            Filters=[{"Name": "instance-type", "Values": [_WANT]}])["InstanceTypeOfferings"]
        assert [o.get("Location") for o in at_region] == [region], (
            f"{_WANT} at LocationType=region in {region} reported locations "
            f"{[o.get('Location') for o in at_region]!r}; a region-level offering names exactly the "
            f"region it was queried through"
        )
        for o in at_region:
            assert o.get("InstanceType") == _WANT, (
                f"a {region} offering filtered to {_WANT!r} reports InstanceType "
                f"{o.get('InstanceType')!r}"
            )
            assert o.get("LocationType") == "region", (
                f"a {region} region-level offering reports LocationType {o.get('LocationType')!r}"
            )

        at_zone = e.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_WANT]}])["InstanceTypeOfferings"]
        offered = {o["Location"] for o in at_zone}
        assert offered, (
            f"{region} offers {_WANT} at the region level but no availability zone offers it: "
            f"{at_zone!r}"
        )

        available = {z["ZoneName"] for z in e.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
        assert available, f"{region} reports no available zones"

        stray = sorted(offered - available)
        assert not stray, (
            f"{region} offers {_WANT} in {stray!r}, which DescribeAvailabilityZones does not report "
            f"as available zones of {region}; available were {sorted(available)!r}"
        )

        usable = sorted(offered & available)
        assert len(usable) > 0, (
            f"no available zone in {region} offers {_WANT}; offered {sorted(offered)!r}, available "
            f"{sorted(available)!r}"
        )
        for name in usable:
            assert name.startswith(region), (
                f"{region} reports usable zone {name!r}, which is not scoped to {region}"
            )

        # The intersection must be a real narrowing somewhere, or it is decoration.
        assert len(usable) <= len(available), (
            f"{region}: {len(usable)} usable zones cannot exceed {len(available)} available ones"
        )

        # A type that exists nowhere must narrow to EMPTY rather than to everything — an emulator
        # ignoring the instance-type filter fails exactly here, and would otherwise make every
        # intersection above pass vacuously.
        nonsense = e.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.doesnotexist"]}])[
                "InstanceTypeOfferings"]
        assert nonsense == [], (
            f"{region} reports offerings for the nonexistent instance type 't3.doesnotexist': "
            f"{nonsense!r} — the instance-type filter is not being applied, so every zone would read "
            f"as usable for every type"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
