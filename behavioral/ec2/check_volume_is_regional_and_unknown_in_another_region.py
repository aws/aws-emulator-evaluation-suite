"""volume-is-regional-and-unknown-in-another-region."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-is-regional-and-unknown-in-another-region"
GROUP = "region-isolation"
SERVICES = ["ec2"]

_VOLUME_ID = re.compile(r"^vol-[0-9a-f]{17}$")
_GONE = "InvalidVolume.NotFound"
_GONE_HEAD = "The volume '"
_GONE_TAIL = "' does not exist."


def _other_region(region: str) -> str:
    """A default-enabled Region other than ``region``."""
    return "us-east-1" if region != "us-east-1" else "us-west-2"


def _wait_budget(ctx, cap: float) -> float:
    """Seconds a wait may take: ``cap``, cut to what the runner leaves, never under 10 s."""
    left = ctx.time_left()
    if left is None:
        return cap
    return max(10.0, min(cap, left - 60.0))


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tagged_ids(client, key: str, value: str) -> list[str]:
    """Every volume id the Region lists under tag ``key``=``value``, across all pages."""
    pages = client.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": f"tag:{key}", "Values": [value]}]
    )
    return sorted(v["VolumeId"] for page in pages for v in page["Volumes"])


def _zones(client) -> dict[str, str]:
    """The Region's availability-zone names, mapped to the Region each reports."""
    resp = client.describe_availability_zones(
        Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
    )
    return {z["ZoneName"]: z["RegionName"] for z in resp["AvailabilityZones"]}


def _delete_volume(ec2, volume_id: str, budget_s: float) -> None:
    """Delete the volume and wait until its Region no longer knows the id."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
        return
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_volumes(VolumeIds=[volume_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"volume still listed {budget_s:.0f} s after DeleteVolume")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EBS volume exists only in the Region that created it: there it reads back in one of that
    Region's zones, while another Region's tag-filtered read lists nothing and its read by id
    answers InvalidVolume.NotFound, the same answer the home Region gives once it is deleted.
    """
    home = ctx.region
    away = _other_region(home)
    ec2 = ctx.client("ec2")
    ec2_away = ctx.client("ec2", region=away)
    marker = ctx.unique_name("sim2real-behav-vol-")

    home_zones = _zones(ec2)
    away_zones = _zones(ec2_away)
    assert home_zones and set(home_zones.values()) == {home}, (
        f"{home} reported zones {home_zones!r}, expected only zones of {home}"
    )
    assert away_zones and set(away_zones.values()) == {away}, (
        f"{away} reported zones {away_zones!r}, expected only zones of {away}"
    )
    zone = sorted(home_zones)[0]

    created = ec2.create_volume(
        AvailabilityZone=zone,
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": marker}]}
        ],
    )
    volume_id = created["VolumeId"]
    ctx.on_cleanup(lambda vid=volume_id: _delete_volume(ec2, vid, _wait_budget(ctx, 240.0)))
    assert _VOLUME_ID.match(volume_id), f"CreateVolume returned id {volume_id!r}"

    deadline = time.monotonic() + _wait_budget(ctx, 300.0)
    while True:
        vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
        if vol["State"] == "available":
            break
        assert time.monotonic() < deadline, f"volume stayed {vol['State']!r} past its wait"
        time.sleep(2)
    assert vol["AvailabilityZone"] == zone, (
        f"volume reads back in zone {vol['AvailabilityZone']!r}, created in {zone!r}"
    )
    assert home_zones.get(vol["AvailabilityZone"]) == home, (
        f"zone {vol['AvailabilityZone']!r} is not one of {home}'s zones {sorted(home_zones)!r}"
    )
    assert vol["AvailabilityZone"] not in away_zones, (
        f"zone {vol['AvailabilityZone']!r} is also listed by {away}"
    )

    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while (home_ids := _tagged_ids(ec2, "sim2real", marker)) != [volume_id]:
        assert time.monotonic() < deadline, (
            f"{home} tag filter listed {len(home_ids)} volume(s), expected exactly the new one"
        )
        time.sleep(2)

    away_ids = _tagged_ids(ec2_away, "sim2real", marker)
    assert away_ids == [], f"{away} tag filter listed {len(away_ids)} volume(s), expected none"

    code, message = _refusal(lambda: ec2_away.describe_volumes(VolumeIds=[volume_id]))
    assert (
        code == _GONE
        and message.startswith(_GONE_HEAD)
        and message.endswith(_GONE_TAIL)
        and _VOLUME_ID.match(message[len(_GONE_HEAD) : -len(_GONE_TAIL)])
    ), (
        f"{away} read by id answered {code!r} / {message!r}"
    )

    again = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    assert [v["VolumeId"] for v in again] == [volume_id], (
        f"{home} no longer lists the volume after the read in {away}: {len(again)} result(s)"
    )

    _delete_volume(ec2, volume_id, _wait_budget(ctx, 240.0))
    code, message = _refusal(lambda: ec2.describe_volumes(VolumeIds=[volume_id]))
    assert (
        code == _GONE
        and message.startswith(_GONE_HEAD)
        and message.endswith(_GONE_TAIL)
        and _VOLUME_ID.match(message[len(_GONE_HEAD) : -len(_GONE_TAIL)])
    ), (
        f"{home} read of the deleted volume answered {code!r} / {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
