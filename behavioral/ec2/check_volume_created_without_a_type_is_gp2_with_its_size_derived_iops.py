"""volume-created-without-a-type-is-gp2-with-its-size-derived-iops."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-created-without-a-type-is-gp2-with-its-size-derived-iops"
GROUP = "ebs-volume-defaults"
SERVICES = ["ec2"]

_GONE = "InvalidVolume.NotFound"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zone(ec2) -> str:
    """An available standard Availability Zone of the run's Region, read from the account."""
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[
                {"Name": "state", "Values": ["available"]},
                {"Name": "zone-type", "Values": ["availability-zone"]},
            ]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available standard Availability Zone"
    return zones[0]


def _volume(ec2, volume_id: str) -> dict:
    vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    assert len(vols) == 1, f"DescribeVolumes for one id returned {len(vols)} volumes"
    return vols[0]


def _until_available(ec2, volume_id: str, budget_s: float) -> dict:
    """Poll the volume until it is available; raise on a timeout or a terminal error state."""
    deadline = time.monotonic() + budget_s
    while True:
        vol = _volume(ec2, volume_id)
        if vol["State"] == "available":
            return vol
        assert vol["State"] == "creating", f"volume reached state {vol['State']!r}, not available"
        if time.monotonic() > deadline:
            raise AssertionError(f"volume still {vol['State']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _create_untyped(ctx, ec2, zone: str, size: int) -> str:
    """A tagged volume created with no VolumeType; its delete is registered at once."""
    resp = ec2.create_volume(
        AvailabilityZone=zone,
        Size=size,
        TagSpecifications=[
            {
                "ResourceType": "volume",
                "Tags": [
                    {"Key": "sim2real", "Value": CHECK},
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-untyped-")},
                ],
            }
        ],
    )
    volume_id = resp["VolumeId"]
    ctx.on_cleanup(_teardown(lambda vid=volume_id: ec2.delete_volume(VolumeId=vid), _GONE))
    assert volume_id.startswith("vol-") and len(volume_id) in (12, 21), (
        f"CreateVolume returned an id of unexpected shape: {volume_id!r}"
    )
    assert resp["VolumeType"] == "gp2", (
        f"CreateVolume with no VolumeType answered type {resp['VolumeType']!r}, expected 'gp2'"
    )
    return volume_id


def _filtered_ids(ec2, ids: list, volume_type: str) -> set:
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[
            {"Name": "volume-id", "Values": ids},
            {"Name": "volume-type", "Values": [volume_type]},
        ]
    )
    return {v["VolumeId"] for page in pages for v in page["Volumes"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A volume created with no VolumeType is stored as gp2, with gp2's 3 IOPS per GiB and its
    100 IOPS floor, no Throughput, and is selected by the gp2 volume-type filter and not by gp3.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVolume.html
    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    budget = max(30.0, min(300.0, left / 3))
    zone = _zone(ec2)

    # 1 GiB sits under the 100 IOPS floor; 40 GiB is above it at 3 IOPS per GiB.
    small_size, large_size = 1, 40
    small = _create_untyped(ctx, ec2, zone, small_size)
    large = _create_untyped(ctx, ec2, zone, large_size)

    for volume_id, size in ((small, small_size), (large, large_size)):
        vol = _until_available(ec2, volume_id, budget)
        want_iops = max(100, 3 * size)
        got = (vol["VolumeType"], vol["Size"], vol.get("Iops"), vol["AvailabilityZone"])
        assert got == ("gp2", size, want_iops, zone), (
            f"a {size} GiB untyped volume read back as (type, size, iops, zone) {got!r}, "
            f"expected {('gp2', size, want_iops, zone)!r}"
        )
        assert "Throughput" not in vol, (
            f"a gp2 volume carries Throughput {vol.get('Throughput')!r}, which only gp3 sets"
        )
        assert vol["MultiAttachEnabled"] is False, (
            f"an untyped volume has MultiAttachEnabled {vol['MultiAttachEnabled']!r}"
        )

    ids = [small, large]
    as_gp2 = _filtered_ids(ec2, ids, "gp2")
    assert as_gp2 == set(ids), f"the gp2 volume-type filter selected {len(as_gp2)} of the 2 volumes"
    as_gp3 = _filtered_ids(ec2, ids, "gp3")
    assert as_gp3 == set(), f"the gp3 volume-type filter selected {len(as_gp3)} untyped volume(s)"

    ec2.delete_volume(VolumeId=small)
    deadline = time.monotonic() + budget
    while True:
        try:
            state = _volume(ec2, small)["State"]
        except ClientError as exc:
            code, msg = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            assert (code, msg) == (_GONE, f"The volume '{small}' does not exist."), (
                f"reading the deleted volume answered {(code, msg)!r}"
            )
            break
        assert state in ("deleting", "deleted"), f"deleted volume reads as {state!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted volume still reads as {state!r} after {budget:.0f}s")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
