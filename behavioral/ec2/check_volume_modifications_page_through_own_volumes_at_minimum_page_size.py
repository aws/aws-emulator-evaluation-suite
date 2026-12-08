"""volume-modifications-page-through-own-volumes-at-minimum-page-size."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-modifications-page-through-own-volumes-at-minimum-page-size"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5  # the smallest MaxResults DescribeVolumesModifications accepts
_VOLUMES = _PAGE + 1


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, floor_s: float = 30.0):
    """Poll ``read()`` until ``done(result)``, within the check's remaining time."""
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}; last read: {result!r}")
        time.sleep(2)


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available Availability Zone"
    return zones[0]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging the modifications of six own volumes at MaxResults=5 returns a full first page with a
    token, then the sixth on a page with no token, and every volume exactly once across the pages.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVolumesModifications.html
    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/Query-Requests.html
    """
    ec2 = ctx.client("ec2")
    zone = _first_zone(ec2)
    run_tag = ctx.unique_name("sim2real-behav-volpage-")

    volume_ids: list[str] = []
    for _ in range(_VOLUMES):
        vol = ec2.create_volume(
            AvailabilityZone=zone, Size=1, VolumeType="gp3",
            TagSpecifications=[{"ResourceType": "volume",
                                "Tags": [{"Key": "sim2real", "Value": run_tag}]}],
        )
        vid = vol["VolumeId"]
        ctx.on_cleanup(_teardown(lambda v=vid: ec2.delete_volume(VolumeId=v),
                                 "InvalidVolume.NotFound"))
        assert vid.startswith("vol-") and len(vid) == 21, f"CreateVolume returned id {vid!r}"
        volume_ids.append(vid)
    own = set(volume_ids)

    _wait_for(
        ctx,
        lambda: {v["VolumeId"]: v["State"] for v in ec2.describe_volumes(VolumeIds=volume_ids)["Volumes"]},
        lambda states: len(states) == _VOLUMES and set(states.values()) == {"available"},
        "every volume to become available",
    )

    for vid in volume_ids:
        mod = ec2.modify_volume(VolumeId=vid, Size=2)["VolumeModification"]
        assert (mod["VolumeId"], mod["OriginalSize"], mod["TargetSize"]) == (vid, 1, 2), (
            f"ModifyVolume answered {mod!r} for {vid}, expected a 1 to 2 GiB modification"
        )

    scope = [{"Name": "volume-id", "Values": volume_ids}]
    _wait_for(
        ctx,
        lambda: {m["VolumeId"] for page in ec2.get_paginator("describe_volumes_modifications")
                 .paginate(Filters=scope) for m in page["VolumesModifications"]},
        lambda seen: seen == own,
        "every modification to be listed",
    )

    first = ec2.describe_volumes_modifications(Filters=scope, MaxResults=_PAGE)
    page_one = [m["VolumeId"] for m in first["VolumesModifications"]]
    assert len(page_one) == _PAGE, (
        f"page 1 at MaxResults={_PAGE} over {_VOLUMES} own volumes held {len(page_one)} items"
    )
    token = first.get("NextToken")
    assert token, f"page 1 carried no NextToken although one volume is left; keys {sorted(first)!r}"

    second = ec2.describe_volumes_modifications(Filters=scope, MaxResults=_PAGE, NextToken=token)
    page_two = [m["VolumeId"] for m in second["VolumesModifications"]]
    assert "NextToken" not in second or not second["NextToken"], (
        f"the last page still carried a NextToken of {len(second['NextToken'])} characters"
    )
    assert len(page_two) == 1, f"page 2 held {len(page_two)} items, expected the one left"

    seen = page_one + page_two
    assert len(seen) == len(set(seen)), f"a volume appeared on both pages: {sorted(seen)!r}"
    assert set(seen) == own, (
        f"the pages listed {sorted(set(seen))!r}, expected exactly the own volumes {sorted(own)!r}"
    )
    for m in first["VolumesModifications"] + second["VolumesModifications"]:
        got = (m["OriginalSize"], m["TargetSize"], m["OriginalVolumeType"], m["TargetVolumeType"])
        assert got == (1, 2, "gp3", "gp3"), f"{m['VolumeId']} lists modification {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
