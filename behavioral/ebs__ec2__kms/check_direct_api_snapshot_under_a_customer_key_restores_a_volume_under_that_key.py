"""direct-api-snapshot-under-a-customer-key-restores-a-volume-under-that-key."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "direct-api-snapshot-under-a-customer-key-restores-a-volume-under-that-key"
GROUP = "encryption"
SERVICES = ["ebs", "ec2", "kms"]

_BLOCK = 524288

KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EBS_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _of_form(pattern: str, value, what: str) -> str:
    """``value`` once it matches ``pattern`` in full; raise naming ``what`` when it does not."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not of its documented form: {value!r}"
    )
    return value


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _poll(fetch, settled, name: str, *, cap_s: float = 900.0):
    """Fetch, and again every 2 s, until ``settled``; past ``cap_s`` raise with the last answer."""
    quit_at = time.monotonic() + cap_s
    while True:
        answer = fetch()
        if settled(answer):
            return answer
        if time.monotonic() > quit_at:
            raise AssertionError(f"{name}: last answer {answer!r} after {cap_s:.0f}s")
        time.sleep(2)


def _block_list(ebs, snapshot_id: str):
    """The snapshot's block list, or None while the direct APIs do not yet serve the snapshot."""
    try:
        return ebs.list_snapshot_blocks(SnapshotId=snapshot_id)["Blocks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _ignore_missing(delete, code: str) -> None:
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _volume_cleanup(ec2, volume_id: str) -> None:
    """Delete the restored volume and wait until it stops listing, before its key is retired."""
    _ignore_missing(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound")
    _poll(
        lambda: [v["State"] for v in ec2.describe_volumes(
            Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Volumes"]],
        lambda states: states in ([], ["deleted"]),
        f"{volume_id} removal",
        cap_s=300.0,
    )


def _key_cleanup(kms, key_id: str) -> None:
    """Schedule the 7-day deletion; refused only counts as done for a key already PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A snapshot written through the EBS direct APIs under a customer KMS key lists in EC2 under
    that key, serves its block back byte for byte, and restores a usable volume under the same key.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-ebsdirect-")

    meta = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_id = _of_form(KEY_ID, meta["KeyMetadata"]["KeyId"], "the new key's KeyId")
    ctx.on_cleanup(lambda: _key_cleanup(kms, key_id))
    key_arn = _of_form(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}",
        kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"], "the new key's ARN",
    )

    started = ebs.start_snapshot(
        VolumeSize=1, Encrypted=True, KmsKeyArn=key_arn, Description=label,
        Tags=[{"Key": "sim2real", "Value": label}], ClientToken=label,
    )
    snap = started["SnapshotId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: ec2.delete_snapshot(SnapshotId=snap),
                                           "InvalidSnapshot.NotFound"))
    _of_form(rf"snap-{EBS_ID}", snap, "the StartSnapshot SnapshotId")
    assert started.get("KmsKeyArn") == key_arn, (
        f"StartSnapshot echoed KmsKeyArn {started.get('KmsKeyArn')!r}, expected the key it was given"
    )

    payload = (label.encode() * (_BLOCK // len(label) + 1))[:_BLOCK]
    ebs.put_snapshot_block(
        SnapshotId=snap, BlockIndex=0, BlockData=payload, DataLength=_BLOCK,
        Checksum=_sha256_b64(payload), ChecksumAlgorithm="SHA256",
    )
    aggregate = _sha256_b64(hashlib.sha256(payload).digest())
    ebs.complete_snapshot(
        SnapshotId=snap, ChangedBlocksCount=1, Checksum=aggregate,
        ChecksumAlgorithm="SHA256", ChecksumAggregationMethod="LINEAR",
    )

    listed = _poll(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0],
                   lambda s: s["State"] == "completed", "snapshot completed in EC2")
    assert (listed["Encrypted"], listed.get("KmsKeyId"), listed["VolumeSize"]) == (True, key_arn, 1), (
        f"EC2 lists the direct-API snapshot as Encrypted={listed['Encrypted']!r} "
        f"KmsKeyId={listed.get('KmsKeyId')!r} VolumeSize={listed['VolumeSize']!r}; "
        f"expected an encrypted 1 GiB snapshot under the customer key"
    )

    blocks = _poll(lambda: _block_list(ebs, snap), lambda b: b is not None,
                   "direct-API block listing of the completed snapshot", cap_s=300.0)
    assert [b["BlockIndex"] for b in blocks] == [0], (
        f"the snapshot lists block indexes {[b['BlockIndex'] for b in blocks]!r}, expected [0]"
    )
    served = ebs.get_snapshot_block(SnapshotId=snap, BlockIndex=0, BlockToken=blocks[0]["BlockToken"])
    body = served["BlockData"].read()
    assert body == payload, (
        f"block 0 came back as {len(body)} bytes with sha256 {hashlib.sha256(body).hexdigest()}; "
        f"expected the {_BLOCK} bytes written, sha256 {hashlib.sha256(payload).hexdigest()}"
    )

    zone = min(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    restored = ec2.create_volume(
        AvailabilityZone=zone, SnapshotId=snap, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _volume_cleanup(ec2, restored))
    _of_form(rf"vol-{EBS_ID}", restored, "the restored VolumeId")
    vol = _poll(lambda: ec2.describe_volumes(VolumeIds=[restored])["Volumes"][0],
                lambda v: v["State"] == "available", "restored volume available")
    assert (vol["Encrypted"], vol.get("KmsKeyId"), vol.get("SnapshotId"), vol["Size"]) == (
        True, key_arn, snap, 1
    ), (
        f"the volume restored from the direct-API snapshot reads Encrypted={vol['Encrypted']!r} "
        f"KmsKeyId={vol.get('KmsKeyId')!r} from-snapshot={vol.get('SnapshotId') == snap} "
        f"Size={vol['Size']!r}; expected 1 GiB under the customer key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
