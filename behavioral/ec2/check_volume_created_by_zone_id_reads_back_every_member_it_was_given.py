"""volume-created-by-zone-id-reads-back-every-member-it-was-given."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-created-by-zone-id-reads-back-every-member-it-was-given"
GROUP = "volumes"
SERVICES = ["ec2"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is accepted only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_volume_and_wait(ec2, volume_id: str, budget_s: float = 120.0) -> None:
    """Delete the volume and poll until EC2 no longer holds it, so its key outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                return
            raise
        if not vols or vols[0]["State"] == "deleted":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"volume still {vols[0]['State']!r} {budget_s}s after its delete")
        time.sleep(2)


def _wait_available(ec2, volume_ids: list[str], budget_s: float) -> list[dict]:
    deadline = time.monotonic() + budget_s
    while True:
        vols = ec2.describe_volumes(VolumeIds=volume_ids)["Volumes"]
        states = {v["VolumeId"]: v["State"] for v in vols}
        if len(vols) == len(volume_ids) and all(s == "available" for s in states.values()):
            return vols
        if any(s == "error" for s in states.values()) or time.monotonic() > deadline:
            raise AssertionError(f"volumes did not all reach 'available': {sorted(states.values())!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeVolumes returns, member by member, what CreateVolume was given: the zone id and the
    zone name it maps to, type, size, IOPS, throughput, multi-attach and the customer key."""
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-volrel-")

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

    key = kms.create_key(
        Description=f"{label} volume key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn), (
        f"CreateKey returned an ARN not of the form arn:<partition>:kms:<region>:<account>:key/<uuid>: {key_arn!r}"
    )
    # Registered before the volumes, so LIFO schedules the key only after they are gone.
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    def _tagspec(name: str) -> list[dict]:
        return [{
            "ResourceType": "volume",
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
        }]

    gp3 = ec2.create_volume(
        AvailabilityZoneId=zone_id, VolumeType="gp3", Size=8, Iops=3100, Throughput=140,
        Encrypted=True, KmsKeyId=key_arn, TagSpecifications=_tagspec(f"{label}-gp3"),
    )
    gp3_id = gp3["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]+", gp3_id), f"CreateVolume returned a gp3 volume id not of the form vol-<hex>: {gp3_id!r}"
    ctx.on_cleanup(lambda v=gp3_id: _delete_volume_and_wait(ec2, v))

    io2 = ec2.create_volume(
        AvailabilityZoneId=zone_id, VolumeType="io2", Size=4, Iops=100, MultiAttachEnabled=True,
        Encrypted=True, KmsKeyId=key_arn, TagSpecifications=_tagspec(f"{label}-io2"),
    )
    io2_id = io2["VolumeId"]
    assert re.fullmatch(r"vol-[0-9a-f]+", io2_id), f"CreateVolume returned an io2 volume id not of the form vol-<hex>: {io2_id!r}"
    assert io2_id != gp3_id, "CreateVolume returned the same volume id for two creates"
    ctx.on_cleanup(lambda v=io2_id: _delete_volume_and_wait(ec2, v))

    left = ctx.time_left()
    budget = 240.0 if left is None else max(5.0, min(240.0, left - 120.0))
    by_id = {v["VolumeId"]: v for v in _wait_available(ec2, [gp3_id, io2_id], budget)}

    want = {
        gp3_id: {"VolumeType": "gp3", "Size": 8, "Iops": 3100, "Throughput": 140, "MultiAttachEnabled": False},
        io2_id: {"VolumeType": "io2", "Size": 4, "Iops": 100, "MultiAttachEnabled": True},
    }
    for vid, expected in want.items():
        got = by_id[vid]
        which = expected["VolumeType"]
        for member, value in expected.items():
            assert got.get(member) == value, f"{which} volume {member} read back {got.get(member)!r}, created {value!r}"
        assert got.get("AvailabilityZoneId") == zone_id, (
            f"{which} volume AvailabilityZoneId read back {got.get('AvailabilityZoneId')!r}, created {zone_id!r}"
        )
        assert got.get("AvailabilityZone") == zone_name, (
            f"{which} volume AvailabilityZone read back {got.get('AvailabilityZone')!r}; "
            f"the zone id it was created in is named {zone_name!r}"
        )
        assert got.get("Encrypted") is True, f"{which} volume Encrypted read back {got.get('Encrypted')!r}"
        assert got.get("KmsKeyId") == key_arn, (
            f"{which} volume KmsKeyId read back {got.get('KmsKeyId')!r}, not the key it was created with"
        )
        assert "SnapshotId" in got and got["SnapshotId"] == "", (
            f"{which} volume created from no snapshot reads SnapshotId {got.get('SnapshotId', '<absent>')!r}, expected ''"
        )
        assert got.get("Attachments") == [], f"{which} volume never attached reads {got.get('Attachments')!r}"

    assert "Throughput" not in by_id[io2_id], (
        f"an io2 volume, which takes no throughput setting, reads Throughput {by_id[io2_id]['Throughput']!r}; expected the member absent"
    )

    # The zone id is a selector too: a filter on it lists both volumes once the tags index.
    filters = [
        {"Name": "availability-zone-id", "Values": [zone_id]},
        {"Name": "tag:Name", "Values": [f"{label}-gp3", f"{label}-io2"]},
    ]
    deadline = time.monotonic() + 60.0
    while True:
        pages = ec2.get_paginator("describe_volumes").paginate(Filters=filters)
        listed = {v["VolumeId"] for page in pages for v in page["Volumes"]}
        if listed == {gp3_id, io2_id} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {gp3_id, io2_id}, (
        f"availability-zone-id filter listed {len(listed)} volume(s), {len(listed & {gp3_id, io2_id})} of the 2 created"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
