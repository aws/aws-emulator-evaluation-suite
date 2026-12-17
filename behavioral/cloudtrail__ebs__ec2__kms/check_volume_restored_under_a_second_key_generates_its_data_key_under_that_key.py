"""volume-restored-under-a-second-key-generates-its-data-key-under-that-key."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "volume-restored-under-a-second-key-generates-its-data-key-under-that-key"
GROUP = "ebs-encryption"
SERVICES = ["cloudtrail", "ebs", "ec2", "kms"]

_BLOCK_BYTES = 524288
_CONTEXT_KEY = "aws:ebs:id"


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


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion; an already pending key is accepted only once read as such."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _new_key(ctx, kms, label: str) -> str:
    meta = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_id = meta["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _retire_key(kms, k))
    arn = meta["KeyMetadata"]["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{re.escape(key_id)}", arn
    ), f"CreateKey returned an ARN of unexpected form: {arn!r}"
    return arn


def _delete_volume(ec2, volume_id: str) -> None:
    """Delete the volume and wait until EC2 no longer finds it, so its key outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
                return
            raise
        if not vols or vols[0]["State"] == "deleted":
            return
        time.sleep(2)
    raise AssertionError(f"volume still present 240 s after its delete: {volume_id}")


def _sealed_snapshot(ctx, ebs, ec2, key_arn: str, label: str) -> str:
    """A one-block snapshot written through the EBS direct API under ``key_arn``, completed."""
    started = ebs.start_snapshot(
        VolumeSize=1, Encrypted=True, KmsKeyArn=key_arn, Description=label,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    snap = started["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda s=snap: ec2.delete_snapshot(SnapshotId=s),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snap), f"StartSnapshot id has odd form: {snap!r}"
    block = (label.encode() * (_BLOCK_BYTES // len(label) + 1))[:_BLOCK_BYTES]
    digest = hashlib.sha256(block).digest()
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=0, BlockData=block, DataLength=_BLOCK_BYTES,
        Checksum=base64.b64encode(digest).decode(), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(
        SnapshotId=snap, ChangedBlocksCount=1,
        Checksum=base64.b64encode(hashlib.sha256(digest).digest()).decode(),
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod="LINEAR",
    )
    deadline = time.monotonic() + 600
    state = None
    while time.monotonic() < deadline:
        state = ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
        if state in ("completed", "error"):
            break
        time.sleep(2)
    assert state == "completed", f"the direct-API snapshot ended in state {state!r}, not 'completed'"
    return snap


def _zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _key_events(trail, key_arn: str, since) -> list:
    events = []
    for page in trail.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": key_arn}],
        StartTime=since,
    ):
        events.extend(json.loads(e["CloudTrailEvent"]) for e in page["Events"])
    return events


def _data_key_record(ctx, trail, key_arn: str, volume_id: str, since) -> dict:
    """The audited GenerateDataKeyWithoutPlaintext on ``key_arn`` bound to ``volume_id``."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(1200.0, left - 300.0))
    pause = 2.0
    while True:
        for record in _key_events(trail, key_arn, since):
            params = record.get("requestParameters") or {}
            context = params.get("encryptionContext") or {}
            if (record.get("eventName") == "GenerateDataKeyWithoutPlaintext"
                    and context.get(_CONTEXT_KEY) == volume_id):
                return record
        if time.monotonic() > deadline:
            raise AssertionError(
                f"no GenerateDataKeyWithoutPlaintext under the volume's key named the volume "
                f"in its encryption context before the deadline"
            )
        time.sleep(pause)
        pause = min(pause * 2, 16.0)  # LookupEvents allows two requests a second


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A volume restored from an encrypted snapshot under a different key gets its data key from
    the key chosen for the volume: KMS audits GenerateDataKeyWithoutPlaintext on that key with the
    volume id as its aws:ebs:id encryption context.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/how-ebs-encryption-works.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/services-ebs.html
    """
    ebs, ec2 = ctx.client("ebs"), ctx.client("ec2")
    kms, trail = ctx.client("kms"), ctx.client("cloudtrail")
    label = ctx.unique_name("sim2real-xsvc-ebskey-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    snapshot_key = _new_key(ctx, kms, f"{label}-snap")
    volume_key = _new_key(ctx, kms, f"{label}-vol")
    snap = _sealed_snapshot(ctx, ebs, ec2, snapshot_key, label)

    created = ec2.create_volume(
        AvailabilityZone=_zone(ec2), SnapshotId=snap, VolumeType="gp3",
        Encrypted=True, KmsKeyId=volume_key,
        TagSpecifications=[{"ResourceType": "volume",
                            "Tags": [{"Key": "sim2real", "Value": label}]}],
    )
    volume_id = created["VolumeId"]
    ctx.on_cleanup(lambda v=volume_id: _delete_volume(ec2, v))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"odd volume id form: {volume_id!r}"

    deadline = time.monotonic() + 300
    vol = {}
    while time.monotonic() < deadline:
        vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
        if vol["State"] in ("available", "error"):
            break
        time.sleep(2)
    assert (vol.get("State"), vol.get("Encrypted"), vol.get("KmsKeyId")) == (
        "available", True, volume_key
    ), (
        f"the restored volume reads State={vol.get('State')!r} Encrypted={vol.get('Encrypted')!r} "
        f"under-volume-key={vol.get('KmsKeyId') == volume_key!r}"
    )

    record = _data_key_record(ctx, trail, volume_key, volume_id, since)
    params = record["requestParameters"]
    assert (record.get("eventSource"), params.get("keyId")) == ("kms.amazonaws.com", volume_key), (
        f"the data-key record reads eventSource={record.get('eventSource')!r} "
        f"keyId-is-volume-key={params.get('keyId') == volume_key!r} "
        f"keyId-shape={re.sub(r'[0-9a-f]', 'x', str(params.get('keyId')))!r}"
    )
    assert record.get("errorCode") is None, (
        f"the audited data-key request failed with {record.get('errorCode')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
