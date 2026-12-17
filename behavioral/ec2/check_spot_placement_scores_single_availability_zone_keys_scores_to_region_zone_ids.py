"""spot-placement-scores-single-availability-zone-keys-scores-to-region-zone-ids."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "spot-placement-scores-single-availability-zone-keys-scores-to-region-zone-ids"
GROUP = "spot-placement"
SERVICES = ["ec2"]

_TYPES = ["t3.micro", "m5.large"]


def _zones_by_id(ec2) -> dict:
    """ZoneId -> (ZoneType, RegionName) for every zone this Region describes, opted in or not."""
    zones = ec2.describe_availability_zones(AllAvailabilityZones=True)["AvailabilityZones"]
    return {z["ZoneId"]: (z["ZoneType"], z["RegionName"]) for z in zones}


def _scores(ec2, **extra) -> list:
    pages = ec2.get_paginator("get_spot_placement_scores").paginate(
        InstanceTypes=_TYPES, TargetCapacity=1, **extra
    )
    return [entry for page in pages for entry in page["SpotPlacementScores"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With SingleAvailabilityZone, each Spot placement score names one Availability Zone id of the
    requested Region, once; without it the same request scores the Region as a whole.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/spot-placement-score.html
    """
    ec2 = ctx.client("ec2")
    zones = _zones_by_id(ec2)
    standard = {zid for zid, (ztype, reg) in zones.items()
                if ztype == "availability-zone" and reg == ctx.region}
    assert standard, f"the Region described no availability-zone typed zones: {zones!r}"

    regional = _scores(ec2, RegionNames=[ctx.region])
    assert len(regional) == 1, f"a Region-level request returned {len(regional)} scores: {regional!r}"
    assert regional[0]["Region"] == ctx.region, f"Region-level score names {regional[0]!r}"
    assert "AvailabilityZoneId" not in regional[0], (
        f"a Region-level score carried a zone id: {regional[0]!r}"
    )

    per_zone = _scores(ec2, RegionNames=[ctx.region], SingleAvailabilityZone=True)
    assert per_zone, "SingleAvailabilityZone returned no scores for the Region"
    zone_ids = [entry.get("AvailabilityZoneId") for entry in per_zone]
    assert all(zone_ids), f"a single-zone score lacked AvailabilityZoneId: {per_zone!r}"
    assert len(set(zone_ids)) == len(zone_ids), f"a zone id was scored twice: {zone_ids!r}"
    assert set(zone_ids) <= standard, (
        f"zone ids {sorted(set(zone_ids) - standard)!r} are not availability zones of "
        f"{ctx.region!r} ({sorted(standard)!r})"
    )
    for entry in per_zone:
        assert entry["Region"] == ctx.region, f"single-zone score names another Region: {entry!r}"
        assert 1 <= entry["Score"] <= 10, f"score outside 1-10: {entry!r}"

    with_local = _scores(ec2, RegionNames=[ctx.region], SingleAvailabilityZone=True,
                         IncludeLocalZones=True)
    local_ids = [entry.get("AvailabilityZoneId") for entry in with_local]
    assert all(local_ids), f"a score with IncludeLocalZones lacked a zone id: {with_local!r}"
    in_region = {zid for zid, (_t, reg) in zones.items() if reg == ctx.region}
    assert set(local_ids) <= in_region, (
        f"IncludeLocalZones scored zone ids {sorted(set(local_ids) - in_region)!r} that "
        f"{ctx.region!r} does not describe"
    )
    assert set(zone_ids) <= set(local_ids), (
        f"IncludeLocalZones dropped availability zones {sorted(set(zone_ids) - set(local_ids))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
