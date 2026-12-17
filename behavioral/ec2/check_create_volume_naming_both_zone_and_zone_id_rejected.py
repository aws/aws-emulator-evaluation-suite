"""create-volume-naming-both-zone-and-zone-id-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-volume-naming-both-zone-and-zone-id-rejected"
GROUP = "volumes"
SERVICES = ["ec2"]

_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_REFUSAL = (
    "InvalidParameterCombination",
    "AvailabilityZone and AvailabilityZoneId can't be used together. Specify only one of these parameters.",
)


def _delete_volume(ec2, volume_id: str) -> None:
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise


def _listed_by_name(ec2, names: list[str], control_id: str, budget_s: float) -> set[str]:
    """Ids the tag:Name filter lists, polled until the control volume is listed and available."""
    deadline = time.monotonic() + budget_s
    while True:
        vols = ec2.describe_volumes(Filters=[{"Name": "tag:Name", "Values": names}])["Volumes"]
        states = {v["VolumeId"]: v["State"] for v in vols}
        if states.get(control_id) == "available":
            return set(states)
        if states.get(control_id) == "error" or time.monotonic() > deadline:
            raise AssertionError(f"the control volume reads {states.get(control_id)!r} through its tag filter")
        # A volume leaves 'creating' within seconds; poll at that pace.
        time.sleep(2)


def _refusal(ctx, ec2, call) -> tuple[str, str]:
    """(code, message) of the refused CreateVolume; a volume wrongly created is deleted, then fails."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    volume_id = made.get("VolumeId")
    if volume_id:
        ctx.on_cleanup(lambda v=volume_id: _delete_volume(ec2, v))
    raise AssertionError(f"CreateVolume was expected to be refused but created a volume in state {made.get('State')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVolume takes a zone by name or by id, never both: naming both is refused with
    InvalidParameterCombination and no volume appears, while the same request by zone id
    alone is valid."""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-volaz-")

    zones = sorted(
        (z["ZoneId"], z["ZoneName"])
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available Availability Zone"
    zone_id, zone_name = zones[0]
    assert re.fullmatch(r"[a-z]+\d*-az\d+", zone_id), f"DescribeAvailabilityZones returned a ZoneId not of the form <code>-az<n>: {zone_id!r}"
    assert re.fullmatch(rf"{re.escape(ctx.region)}[a-z]", zone_name), (
        f"DescribeAvailabilityZones returned a ZoneName not of the form <region><letter>: {zone_name!r}"
    )

    def _spec(name: str) -> list[dict]:
        return [{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    refused_name, control_name = f"{label}-refused", f"{label}-control"
    base = {"VolumeType": "gp3", "Size": 1}

    # The legal neighbour: the zone by id alone passes every check a real create makes.
    control = _refusal(
        ctx, ec2,
        lambda: ec2.create_volume(AvailabilityZoneId=zone_id, DryRun=True, TagSpecifications=_spec(refused_name), **base),
    )
    assert control == _DRY_RUN, f"CreateVolume by zone id alone, as a dry run, answered {control!r}"

    got = _refusal(
        ctx, ec2,
        lambda: ec2.create_volume(
            AvailabilityZone=zone_name, AvailabilityZoneId=zone_id, TagSpecifications=_spec(refused_name), **base
        ),
    )
    assert got == _REFUSAL, f"CreateVolume naming both the zone and its id answered {got!r}, expected {_REFUSAL!r}"

    # Created after the refusal, the control proves the same tag filter finds a volume.
    control_id = ec2.create_volume(AvailabilityZoneId=zone_id, TagSpecifications=_spec(control_name), **base)["VolumeId"]
    ctx.on_cleanup(lambda v=control_id: _delete_volume(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]+", control_id), f"CreateVolume returned an id not of the form vol-<hex>: {control_id!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    listed = _listed_by_name(ec2, [refused_name, control_name], control_id, budget)
    assert listed == {control_id}, (
        f"the tag filter listed {len(listed)} volume(s); only the control was created, the refused request made none"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
