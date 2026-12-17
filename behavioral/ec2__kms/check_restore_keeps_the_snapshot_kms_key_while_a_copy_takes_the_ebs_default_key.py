"""restore-keeps-the-snapshot-kms-key-while-a-copy-takes-the-ebs-default-key."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-keeps-the-snapshot-kms-key-while-a-copy-takes-the-ebs-default-key"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]

KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EBS_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _matching(pattern: str, value, what: str) -> str:
    """Hand back ``value`` if it matches ``pattern`` in full, else raise naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} lacks its documented form: {value!r}"
    )
    return value


def _until(read, ok, label: str, *, limit_s: float = 900.0):
    """Re-read every 2 s until ``ok(value)``; raise naming the last value when ``limit_s`` passes."""
    end = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{label}: last read {value!r} after {limit_s:.0f}s")
        time.sleep(2)


def _gone_ok(fn, *codes: str):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; a refusal counts only when the key already reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _drop_volume(ec2, volume_id: str) -> None:
    """Delete the volume and wait until it no longer lists, since EBS uses its key until then."""
    _gone_ok(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")
    _until(
        lambda: [v["State"] for v in ec2.describe_volumes(
            Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Volumes"]],
        lambda states: states in ([], ["deleted"]),
        f"volume {volume_id} deletion",
        limit_s=300.0,
    )


def _volume(ec2, volume_id: str) -> dict:
    return ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]


def _snapshot(ec2, snapshot_id: str) -> dict:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A volume restored from a KMS-encrypted snapshot keeps the snapshot's key, while a copy that
    names no key is encrypted under the Region's EBS default key; a named key wins in both.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-snapkey-")

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]

    key_arn = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{KEY_ID}"
    keys = {}
    for role in ("source", "replacement"):
        meta = kms.create_key(
            Description=f"{label} {role}", Tags=[{"TagKey": "sim2real", "TagValue": label}]
        )["KeyMetadata"]
        ctx.on_cleanup(lambda k=meta["KeyId"]: _retire_key(kms, k))
        _matching(KEY_ID, meta["KeyId"], f"the {role} key's KeyId")
        keys[role] = meta
    arn = {
        role: _matching(
            rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{m['KeyId']}",
            kms.describe_key(KeyId=m["KeyId"])["KeyMetadata"]["Arn"], f"the {role} key's ARN",
        )
        for role, m in keys.items()
    }
    assert arn["source"] != arn["replacement"], f"two new keys share one ARN: {arn!r}"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region lists no available Availability Zone"
    zone = zones[0]

    origin = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True,
        KmsKeyId=keys["source"]["KeyId"], TagSpecifications=spec("volume"),
    )["VolumeId"]
    ctx.on_cleanup(lambda v=origin: _drop_volume(ec2, v))
    _matching(rf"vol-{EBS_ID}", origin, "the source VolumeId")
    _until(lambda: _volume(ec2, origin)["State"], lambda s: s == "available", "source volume")

    snap = ec2.create_snapshot(VolumeId=origin, TagSpecifications=spec("snapshot"))["SnapshotId"]
    ctx.on_cleanup(lambda s=snap: _gone_ok(lambda: ec2.delete_snapshot(SnapshotId=s),
                                           "InvalidSnapshot.NotFound"))
    _matching(rf"snap-{EBS_ID}", snap, "the SnapshotId")
    done = _until(lambda: _snapshot(ec2, snap), lambda s: s["State"] == "completed", "snapshot")
    assert (done["Encrypted"], done.get("KmsKeyId")) == (True, arn["source"]), (
        f"snapshot of a volume under the source key reads Encrypted={done['Encrypted']!r}, "
        f"KmsKeyId={done.get('KmsKeyId')!r}; expected the source key ARN"
    )

    restored = {}
    for role, extra in (("inherit", {}),
                        ("rekey", {"Encrypted": True, "KmsKeyId": keys["replacement"]["KeyId"]})):
        vid = ec2.create_volume(
            AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3",
            TagSpecifications=spec("volume"), **extra,
        )["VolumeId"]
        ctx.on_cleanup(lambda v=vid: _drop_volume(ec2, v))
        restored[role] = _matching(rf"vol-{EBS_ID}", vid, f"the {role} restore's VolumeId")

    copies = {}
    for role, extra in (("default", {}),
                        ("rekey", {"Encrypted": True, "KmsKeyId": keys["replacement"]["KeyId"]})):
        sid = ec2.copy_snapshot(
            SourceSnapshotId=snap, SourceRegion=ctx.region, Description=f"{label} {role}",
            TagSpecifications=spec("snapshot"), **extra,
        )["SnapshotId"]
        ctx.on_cleanup(lambda s=sid: _gone_ok(lambda: ec2.delete_snapshot(SnapshotId=s),
                                              "InvalidSnapshot.NotFound"))
        copies[role] = _matching(rf"snap-{EBS_ID}", sid, f"the {role} copy's SnapshotId")

    expect = {"inherit": arn["source"], "rekey": arn["replacement"]}
    copy_expect = {"rekey": arn["replacement"]}
    for role, vid in restored.items():
        vol = _until(lambda v=vid: _volume(ec2, v), lambda v: v["State"] == "available",
                     f"{role} restore")
        assert (vol["State"], vol["Encrypted"], vol.get("KmsKeyId"), vol.get("SnapshotId")) == (
            "available", True, expect[role], snap
        ), (
            f"{role} restore of the snapshot reads State={vol['State']!r} "
            f"Encrypted={vol['Encrypted']!r} KmsKeyId={vol.get('KmsKeyId')!r} "
            f"SnapshotId matches={vol.get('SnapshotId') == snap}; expected available under "
            f"the {'source' if role == 'inherit' else 'replacement'} key"
        )

    finished = {
        role: _until(lambda s=sid: _snapshot(ec2, s), lambda s: s["State"] == "completed",
                     f"{role} copy")
        for role, sid in copies.items()
    }
    # The Region's default EBS key, read after the copies so an AWS managed default exists.
    default_ref = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    copy_expect["default"] = _matching(
        key_arn, kms.describe_key(KeyId=default_ref)["KeyMetadata"]["Arn"], "the EBS default key's ARN"
    )
    assert copy_expect["default"] != arn["source"], "the EBS default key resolved to the source key"
    for role, copy in finished.items():
        assert (copy["Encrypted"], copy.get("KmsKeyId")) == (True, copy_expect[role]), (
            f"{role} copy of the snapshot reads Encrypted={copy['Encrypted']!r} "
            f"KmsKeyId={copy.get('KmsKeyId')!r}; expected the "
            f"{'EBS default' if role == 'default' else 'replacement'} key ARN {copy_expect[role]!r}"
        )

    for role, meta in keys.items():
        state = kms.describe_key(KeyId=meta["KeyId"])["KeyMetadata"]["KeyState"]
        assert state == "Enabled", f"the {role} key reads {state!r} after EBS used it"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
