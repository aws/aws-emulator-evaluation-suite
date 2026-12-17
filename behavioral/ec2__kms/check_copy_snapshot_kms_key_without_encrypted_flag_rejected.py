"""copy-snapshot-kms-key-without-encrypted-flag-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-snapshot-kms-key-without-encrypted-flag-rejected"
GROUP = "encryption"
SERVICES = ["ec2", "kms"]

KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EBS_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _shaped(pattern: str, value, what: str) -> str:
    """Return ``value`` once it matches ``pattern`` in full; raise naming ``what`` otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} does not have its documented form: {value!r}"
    )
    return value


def _settle(fetch, accept, what: str, *, budget_s: float = 900.0):
    """Fetch now and every 2 s until ``accept`` passes; raise quoting the last fetch at the budget."""
    give_up = time.monotonic() + budget_s
    while True:
        seen = fetch()
        if accept(seen):
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"{what}: still {seen!r} after {budget_s:.0f}s")
        time.sleep(2)


def _denial(attempt) -> tuple[str, str]:
    """The code and message of a refused ``attempt``; success raises, quoting the response."""
    try:
        reply = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _delete_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _delete_volume(ec2, volume_id: str) -> None:
    """Remove the volume and wait for it to stop listing; its key is retired only afterwards."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _settle(
        lambda: [v["State"] for v in ec2.describe_volumes(
            Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Volumes"]],
        lambda states: states in ([], ["deleted"]),
        f"volume {volume_id} removed",
        budget_s=300.0,
    )


def _schedule_key(kms, key_id: str) -> None:
    """Schedule deletion in 7 days; a refusal is accepted only when the key reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _labelled_snapshots(ec2, label: str) -> list[str]:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
    )
    return sorted(s["SnapshotId"] for page in pages for s in page["Snapshots"])


def _delete_unexpected_copies(ec2, label: str, source: str) -> None:
    """Delete every tagged snapshot but the source, so a copy a lenient target starts is removed."""
    for extra in _labelled_snapshots(ec2, label):
        if extra != source:
            _delete_snapshot(ec2, extra)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopySnapshot naming a KMS key without Encrypted=true is refused with
    InvalidParameterDependency and copies nothing; with the flag the copy completes under that key.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-cpykey-")
    marks = [{"Key": "sim2real", "Value": label}]

    made = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    target_key = _shaped(KEY_ID, made["KeyMetadata"]["KeyId"], "the new key's KeyId")
    ctx.on_cleanup(lambda: _schedule_key(kms, target_key))
    target_arn = _shaped(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{target_key}",
        kms.describe_key(KeyId=target_key)["KeyMetadata"]["Arn"], "the new key's ARN",
    )

    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    zone = min(z["ZoneName"] for z in zones)

    # The source is unencrypted, so the named key alone decides whether the copy is encrypted.
    plain = ec2.create_volume(
        AvailabilityZone=zone, Size=1, VolumeType="gp3", Encrypted=False,
        TagSpecifications=[{"ResourceType": "volume", "Tags": marks}],
    )["VolumeId"]
    ctx.on_cleanup(lambda: _delete_volume(ec2, plain))
    _shaped(rf"vol-{EBS_ID}", plain, "the unencrypted volume's VolumeId")
    _settle(lambda: ec2.describe_volumes(VolumeIds=[plain])["Volumes"][0]["State"],
            lambda s: s == "available", "unencrypted volume available")

    source = ec2.create_snapshot(
        VolumeId=plain, TagSpecifications=[{"ResourceType": "snapshot", "Tags": marks}]
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, source))
    _shaped(rf"snap-{EBS_ID}", source, "the source SnapshotId")
    first = _settle(lambda: ec2.describe_snapshots(SnapshotIds=[source])["Snapshots"][0],
                    lambda s: s["State"] == "completed", "source snapshot completed")
    assert first["Encrypted"] is False, f"the source snapshot reads Encrypted={first['Encrypted']!r}"

    # Registered before the refused call, so a copy a lenient target starts anyway is deleted.
    ctx.on_cleanup(lambda: _delete_unexpected_copies(ec2, label, source))
    got = _denial(lambda: ec2.copy_snapshot(
        SourceSnapshotId=source, SourceRegion=ctx.region, KmsKeyId=target_key,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marks}],
    ))
    stray = [s for s in _labelled_snapshots(ec2, label) if s != source]
    assert got == (
        "InvalidParameterDependency",
        "The parameter KmsKeyId requires the parameter Encrypted to be set.",
    ), f"CopySnapshot with KmsKeyId and no Encrypted flag answered {got!r}"
    assert stray == [], f"the refused CopySnapshot left {len(stray)} tagged snapshot copy(ies)"

    copy = ec2.copy_snapshot(
        SourceSnapshotId=source, SourceRegion=ctx.region, KmsKeyId=target_key, Encrypted=True,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marks}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda: _delete_snapshot(ec2, copy))
    _shaped(rf"snap-{EBS_ID}", copy, "the encrypted copy's SnapshotId")
    landed = _settle(lambda: ec2.describe_snapshots(SnapshotIds=[copy])["Snapshots"][0],
                     lambda s: s["State"] == "completed", "encrypted copy completed")
    assert (landed["Encrypted"], landed.get("KmsKeyId")) == (True, target_arn), (
        f"the Encrypted=true copy reads Encrypted={landed['Encrypted']!r} "
        f"KmsKeyId={landed.get('KmsKeyId')!r}; expected the named key's ARN"
    )
    owned = _settle(lambda: _labelled_snapshots(ec2, label),
                    lambda ids: ids == sorted([source, copy]), "tagged snapshots settle",
                    budget_s=120.0)
    assert owned == sorted([source, copy]), f"tagged snapshots number {len(owned)}, expected two"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
