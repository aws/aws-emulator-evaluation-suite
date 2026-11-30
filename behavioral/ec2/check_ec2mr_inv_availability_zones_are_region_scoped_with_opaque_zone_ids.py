"""ec2mr-inv-availability-zones-are-region-scoped-with-opaque-zone-ids."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-availability-zones-are-region-scoped-with-opaque-zone-ids"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

# the three regions under test for cross-region disjointness, not a pinned resource region
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Three per-region clients see three disjoint zone sets, each zone self-reporting the region
    it was reached through, and each carrying a ZoneId distinct from its ZoneName — the alias a
    caller must not collapse into the physical identifier, or every AZ-scoped placement is a guess.
    """
    seen: dict[str, set[str]] = {}

    for region in _REGIONS:
        e = ctx.client("ec2", region=region)
        zones = e.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]

        assert len(zones) >= 2, (
            f"{region} reports {len(zones)} available zones; every commercial region has at least "
            f"two: {zones!r}"
        )

        names: set[str] = set()
        for z in zones:
            name, zid = z.get("ZoneName"), z.get("ZoneId")
            assert name, f"a zone in {region} carries no ZoneName: {z!r}"
            assert zid, f"zone {name!r} in {region} carries no ZoneId: {z!r}"
            assert name.startswith(region), (
                f"zone {name!r} was returned by a {region} client but its name is not scoped to "
                f"{region}"
            )
            assert z.get("RegionName") == region, (
                f"zone {name!r} reports RegionName {z.get('RegionName')!r} but was reached through a "
                f"{region} client"
            )
            assert zid != name, (
                f"zone {name!r} reports ZoneId {zid!r} — the same string as its name. ZoneId is an "
                f"account-independent physical identifier and ZoneName is a per-account alias for it; "
                f"collapsing the two teaches a caller a mapping that does not hold in any other account"
            )
            assert z.get("ZoneType") == "availability-zone", (
                f"zone {name!r} reports ZoneType {z.get('ZoneType')!r}; the default enumeration must "
                f"return availability zones, not local or wavelength zones"
            )
            names.add(name)

        ids = {z["ZoneId"] for z in zones}
        assert len(ids) == len(zones), (
            f"{region} returned {len(zones)} zones but only {len(ids)} distinct ZoneIds: "
            f"{sorted(ids)!r}"
        )
        seen[region] = names

    for a in _REGIONS:
        for b in _REGIONS:
            if a < b:
                overlap = seen[a] & seen[b]
                assert not overlap, (
                    f"{a} and {b} both report zones {sorted(overlap)!r}; a zone belongs to exactly "
                    f"one region, and a shared one means the three per-region clients are reading one "
                    f"merged catalogue"
                )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
