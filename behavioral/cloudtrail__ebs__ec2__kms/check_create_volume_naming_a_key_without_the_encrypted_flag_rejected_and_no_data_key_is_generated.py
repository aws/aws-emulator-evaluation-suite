"""create-volume-naming-a-key-without-the-encrypted-flag-rejected-and-no-data-key-is-generated."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-volume-naming-a-key-without-the-encrypted-flag-rejected-and-no-data-key-is-generated"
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refused call; an accepted call raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateVolume to be refused, but it returned {result!r}")


def _volumes_tagged(ec2, value: str) -> list:
    found = []
    for page in ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [value]}]
    ):
        found.extend(v["VolumeId"] for v in page["Volumes"])
    return found


def _remove_tagged(ec2, value: str) -> None:
    for volume_id in _volumes_tagged(ec2, value):
        _delete_volume(ec2, volume_id)


def _contexts_through_marker(ctx, trail, key_arn: str, volume_id: str, marker: str, since) -> set:
    """Every aws:ebs:id KMS audits for data keys under ``key_arn``, read once both ``volume_id``'s
    data key and the later ``marker`` TagResource on that key are audited."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(1200.0, left - 300.0))
    pause = 2.0
    while True:
        records = _key_events(trail, key_arn, since)
        seen = {
            ((r.get("requestParameters") or {}).get("encryptionContext") or {}).get(_CONTEXT_KEY)
            for r in records
            if r.get("eventName") == "GenerateDataKeyWithoutPlaintext"
        }
        marked = any(
            r.get("eventName") == "TagResource"
            and marker in json.dumps((r.get("requestParameters") or {}).get("tags"))
            for r in records
        )
        if volume_id in seen and marked:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the audit never showed both the accepted restore's data key "
                f"(seen={volume_id in seen!r}) and the later marker (seen={marked!r})"
            )
        time.sleep(pause)
        pause = min(pause * 2, 16.0)  # LookupEvents allows two requests a second


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """CreateVolume from an encrypted snapshot that names a KMS key with Encrypted false is refused,
    creates no volume and draws no data key under that key, while the same call with Encrypted true
    restores a volume whose data key KMS audits under the named key.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVolume.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/services-ebs.html
    """
    ebs, ec2 = ctx.client("ebs"), ctx.client("ec2")
    kms, trail = ctx.client("kms"), ctx.client("cloudtrail")
    label = ctx.unique_name("sim2real-xsvc-ebsref-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    snapshot_key = _new_key(ctx, kms, f"{label}-snap")
    named_key = _new_key(ctx, kms, f"{label}-named")
    snap = _sealed_snapshot(ctx, ebs, ec2, snapshot_key, label)
    zone = _zone(ec2)

    refused_tag = f"{label}-refused"
    # Registered before the refused call, so a volume a lenient target creates is deleted.
    ctx.on_cleanup(lambda: _remove_tagged(ec2, refused_tag))
    refused = _refusal(lambda: ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3",
        Encrypted=False, KmsKeyId=named_key,
        TagSpecifications=[{"ResourceType": "volume",
                            "Tags": [{"Key": "sim2real", "Value": refused_tag}]}],
    ))
    assert refused == (
        "InvalidParameterDependency",
        "The parameter [KmsKeyId] requires the parameter Encrypted to be set.",
    ), (
        f"CreateVolume naming a key with Encrypted false answered {refused!r}"
    )
    stray = _volumes_tagged(ec2, refused_tag)
    assert stray == [], f"the refused CreateVolume left {len(stray)} volume(s) behind"

    created = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3",
        Encrypted=True, KmsKeyId=named_key,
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
    assert (vol.get("State"), vol.get("KmsKeyId")) == ("available", named_key), (
        f"the Encrypted=true twin reads State={vol.get('State')!r} "
        f"under-named-key={vol.get('KmsKeyId') == named_key!r}"
    )

    stray = _volumes_tagged(ec2, refused_tag)
    assert stray == [], (
        f"once the twin is available, the refused CreateVolume shows {len(stray)} volume(s)"
    )

    # A marker on the key issued after both CreateVolume calls bounds the audit read: once it
    # shows, a data key the refused call drew would have had as long to appear as the twin's.
    marker = f"{label}-marker"
    kms.tag_resource(KeyId=named_key, Tags=[{"TagKey": "audit-marker", "TagValue": marker}])
    tags_read = {
        t["TagKey"]: t["TagValue"] for t in kms.list_resource_tags(KeyId=named_key)["Tags"]
    }
    assert tags_read.get("audit-marker") == marker, "the marker tag does not read back on the key"
    contexts = _contexts_through_marker(ctx, trail, named_key, volume_id, marker, since)
    assert contexts == {volume_id}, (
        f"data keys under the named key were audited for {len(contexts)} context(s), "
        f"expected only the accepted twin's volume"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
