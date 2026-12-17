"""volume-from-kms-encrypted-snapshot-with-encryption-off-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-from-kms-encrypted-snapshot-with-encryption-off-rejected"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]

KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EBS_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _form(pattern: str, value, what: str) -> str:
    """``value`` when it matches ``pattern`` in full; otherwise raise naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not in its documented form: {value!r}"
    )
    return value


def _await(read, ok, label: str, *, limit_s: float = 900.0):
    """Read, then every 2 s, until ``ok`` holds; raise with the last value once ``limit_s`` is spent."""
    stop = time.monotonic() + limit_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label} never held; last read {value!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused call; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quiet_delete(fn, missing: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != missing:
            raise


def _key_teardown(kms, key_id: str) -> None:
    """Schedule deletion; an invalid-state refusal passes only for a key already PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _volume_teardown(ec2, volume_id: str) -> None:
    """Delete, then wait until the volume is gone before its key may be scheduled for deletion."""
    _quiet_delete(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")
    _await(
        lambda: [v["State"] for v in ec2.describe_volumes(
            Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Volumes"]],
        lambda states: states in ([], ["deleted"]),
        f"deletion of {volume_id}",
        limit_s=300.0,
    )


def _restores_of(ec2, snapshot_id: str) -> list[str]:
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}]
    )
    return sorted(v["VolumeId"] for page in pages for v in page["Volumes"])


def _remove_restores(ec2, snapshot_id: str) -> None:
    """Delete every volume restored from the snapshot, so one a lenient target creates is removed."""
    for volume_id in _restores_of(ec2, snapshot_id):
        _volume_teardown(ec2, volume_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVolume from a snapshot encrypted under a customer KMS key with Encrypted=false is
    refused with InvalidParameterCombination and creates no volume; with Encrypted=true it restores.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-encoff-")
    tagged = [{"Key": "sim2real", "Value": label}]

    key = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_id = _form(KEY_ID, key["KeyMetadata"]["KeyId"], "the new key's KeyId")
    ctx.on_cleanup(lambda: _key_teardown(kms, key_id))
    key_arn = _form(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}",
        kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"], "the new key's ARN",
    )

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]

    base = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=True, KmsKeyId=key_id,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tagged}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _volume_teardown(ec2, base))
    _form(rf"vol-{EBS_ID}", base, "the source VolumeId")
    _await(lambda: ec2.describe_volumes(VolumeIds=[base])["Volumes"][0]["State"],
           lambda s: s == "available", "source volume available")

    snap = ec2.create_snapshot(
        VolumeId=base, TagSpecifications=[{"ResourceType": "snapshot", "Tags": tagged}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _quiet_delete(lambda: ec2.delete_snapshot(SnapshotId=snap),
                                         "InvalidSnapshot.NotFound"))
    _form(rf"snap-{EBS_ID}", snap, "the SnapshotId")
    taken = _await(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0],
                   lambda s: s["State"] == "completed", "snapshot completed")
    assert (taken["Encrypted"], taken.get("KmsKeyId")) == (True, key_arn), (
        f"the snapshot reads Encrypted={taken['Encrypted']!r} under "
        f"KmsKeyId={taken.get('KmsKeyId')!r}; expected the customer key ARN"
    )

    # Registered before the refused call, so a volume a lenient target creates anyway is deleted.
    ctx.on_cleanup(lambda: _remove_restores(ec2, snap))
    refused = _refusal(lambda: ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3", Encrypted=False,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tagged}],
    ))
    assert refused == (
        "InvalidParameterCombination",
        "EncryptedVolume parameter [false] is inconsistent with snapshot encryption state [true]",
    ), f"CreateVolume with Encrypted=false from an encrypted snapshot answered {refused!r}"
    leaked = _restores_of(ec2, snap)
    assert leaked == [], f"the refused CreateVolume left {len(leaked)} volume(s) restored from the snapshot"

    allowed = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3", Encrypted=True,
        TagSpecifications=[{"ResourceType": "volume", "Tags": tagged}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _volume_teardown(ec2, allowed))
    _form(rf"vol-{EBS_ID}", allowed, "the control restore's VolumeId")
    ready = _await(lambda: ec2.describe_volumes(VolumeIds=[allowed])["Volumes"][0],
                   lambda v: v["State"] == "available", "control restore available")
    assert (ready["Encrypted"], ready.get("KmsKeyId")) == (True, key_arn), (
        f"the Encrypted=true restore reads Encrypted={ready['Encrypted']!r} "
        f"KmsKeyId={ready.get('KmsKeyId')!r}; expected the snapshot's customer key ARN"
    )
    listed = _await(lambda: _restores_of(ec2, snap), lambda ids: ids == [allowed],
                    "the control restore listed by snapshot", limit_s=120.0)
    assert listed == [allowed], f"restores of the snapshot list {len(listed)} volume(s), expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
