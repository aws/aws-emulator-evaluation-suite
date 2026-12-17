"""zone-type-filter-partitions-zones-and-local-zones-name-their-parent."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "zone-type-filter-partitions-zones-and-local-zones-name-their-parent"
GROUP = "availability-zones"
SERVICES = ["ec2"]

_TYPES = ("availability-zone", "local-zone", "wavelength-zone")


def _zones(ec2, zone_type=None):
    kwargs = {"AllAvailabilityZones": True}
    if zone_type is not None:
        kwargs["Filters"] = [{"Name": "zone-type", "Values": [zone_type]}]
    return {z["ZoneName"]: z for z in ec2.describe_availability_zones(**kwargs)["AvailabilityZones"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The zone-type filter splits the Region's zones by ZoneType without overlap, and the Region's
    Local Zones are listed, each naming a parent zone of this Region by ParentZoneName and ParentZoneId.

    Reference: https://docs.aws.amazon.com/local-zones/latest/ug/getting-started.html
    """
    ec2 = ctx.client("ec2")
    everything = _zones(ec2)
    by_type = {t: _zones(ec2, t) for t in _TYPES}

    zones = by_type["availability-zone"]
    assert zones, "the zone-type filter availability-zone returned no zones for the Region"
    for zone_type, found in by_type.items():
        wrong = {n: z.get("ZoneType") for n, z in found.items() if z.get("ZoneType") != zone_type}
        assert not wrong, f"the zone-type filter {zone_type!r} returned zones of another type: {wrong!r}"
        other_region = sorted(n for n, z in found.items() if z.get("RegionName") != ctx.region)
        assert not other_region, f"zones outside {ctx.region!r} were returned: {other_region!r}"

    names = [set(found) for found in by_type.values()]
    assert sum(len(n) for n in names) == len(set().union(*names)), (
        f"a zone was returned under two zone types: {[sorted(n) for n in names]!r}"
    )
    covered = set().union(*names)
    assert covered == set(everything), (
        f"zones with no zone type: {sorted(set(everything) - covered)!r}; "
        f"zone-typed zones missing from the unfiltered list: {sorted(covered - set(everything))!r}"
    )

    for name, zone in zones.items():
        assert "ParentZoneName" not in zone, (
            f"availability zone {name!r} names a parent {zone.get('ParentZoneName')!r}"
        )
    assert by_type["local-zone"], f"the zone-type filter local-zone returned no zones for {ctx.region!r}"
    for name, zone in by_type["local-zone"].items():
        parent = zone.get("ParentZoneName")
        assert parent in zones, f"local zone {name!r} names parent {parent!r}, not a zone of the Region"
        assert zone.get("ParentZoneId") == zones[parent]["ZoneId"], (
            f"local zone {name!r} names parent id {zone.get('ParentZoneId')!r}, but its parent "
            f"{parent!r} has ZoneId {zones[parent]['ZoneId']!r}"
        )
        assert zone.get("GroupName") != ctx.region, (
            f"local zone {name!r} reports the Region's own zone group {zone.get('GroupName')!r}"
        )

    bogus = ec2.describe_availability_zones(
        AllAvailabilityZones=True, Filters=[{"Name": "zone-type", "Values": ["local_zone"]}]
    )["AvailabilityZones"]
    assert bogus == [], (
        f"the zone-type value 'local_zone', which no zone has, matched {[z['ZoneName'] for z in bogus]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
