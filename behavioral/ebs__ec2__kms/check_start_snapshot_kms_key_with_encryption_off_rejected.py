"""start-snapshot-kms-key-with-encryption-off-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-kms-key-with-encryption-off-rejected"
GROUP = "encryption"
SERVICES = ["ebs", "ec2", "kms"]

KEY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
EBS_ID = r"(?:[0-9a-f]{8}|[0-9a-f]{17})"


def _documented(pattern: str, value, what: str) -> str:
    """Return ``value`` when it matches ``pattern`` in full; raise naming ``what`` otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not in the form AWS documents: {value!r}"
    )
    return value


def _keep_polling(look, good, about: str, *, ceiling_s: float = 600.0):
    """Look now and every 2 s until ``good``; once ``ceiling_s`` passes raise with the last look."""
    halt = time.monotonic() + ceiling_s
    while True:
        seen = look()
        if good(seen):
            return seen
        if time.monotonic() > halt:
            raise AssertionError(f"{about}: last look {seen!r} after {ceiling_s:.0f}s")
        time.sleep(2)


def _drop_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _drop_key(kms, key_id: str) -> None:
    """Schedule deletion in 7 days; a refusal passes only when the key already reads PendingDeletion."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _tagged_snapshots(ec2, label: str) -> list[str]:
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "tag:sim2real", "Values": [label]}]
    )
    return sorted(s["SnapshotId"] for page in pages for s in page["Snapshots"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartSnapshot naming a KMS key while Encrypted is false is refused with ValidationException
    and starts no snapshot; with Encrypted=true the snapshot completes under that key.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    label = ctx.unique_name("sim2real-xsvc-ebsoff-")
    marker = [{"Key": "sim2real", "Value": label}]

    made = kms.create_key(Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}])
    key_id = _documented(KEY_ID, made["KeyMetadata"]["KeyId"], "the new key's KeyId")
    ctx.on_cleanup(lambda: _drop_key(kms, key_id))
    key_arn = _documented(
        rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{key_id}",
        kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"], "the new key's ARN",
    )

    try:
        lenient = ebs.start_snapshot(
            VolumeSize=1, Encrypted=False, KmsKeyArn=key_arn, Tags=marker,
            ClientToken=f"{label}-off",
        )
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _drop_snapshot(ec2, lenient["SnapshotId"]))
        raise AssertionError(
            f"StartSnapshot with Encrypted=false and a KMS key was accepted: {lenient!r}"
        )
    assert refused == (
        "ValidationException", "Encrypt cannot be false when KmsKeyArn is specified"
    ), (
        f"StartSnapshot with Encrypted=false and a KMS key answered {refused!r}"
    )
    # The absence read; the control listing below, of exactly the started snapshot, shows the
    # same tag filter finds a snapshot this label marks.
    stray = _tagged_snapshots(ec2, label)
    assert stray == [], f"the refused StartSnapshot left {len(stray)} tagged snapshot(s)"

    accepted = ebs.start_snapshot(
        VolumeSize=1, Encrypted=True, KmsKeyArn=key_arn, Tags=marker, ClientToken=f"{label}-on",
    )
    snap = accepted["SnapshotId"]
    ctx.on_cleanup(lambda: _drop_snapshot(ec2, snap))
    _documented(rf"snap-{EBS_ID}", snap, "the started SnapshotId")
    assert accepted.get("KmsKeyArn") == key_arn, (
        f"the Encrypted=true StartSnapshot echoed KmsKeyArn {accepted.get('KmsKeyArn')!r}"
    )
    ebs.complete_snapshot(SnapshotId=snap, ChangedBlocksCount=0)
    view = _keep_polling(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0],
                         lambda s: s["State"] == "completed", "the started snapshot completed")
    assert (view["Encrypted"], view.get("KmsKeyId")) == (True, key_arn), (
        f"EC2 lists the started snapshot as Encrypted={view['Encrypted']!r} "
        f"KmsKeyId={view.get('KmsKeyId')!r}; expected the customer key"
    )
    found = _keep_polling(lambda: _tagged_snapshots(ec2, label), lambda ids: ids == [snap],
                          "the completed snapshot listed by its tag", ceiling_s=180.0)
    assert found == [snap], f"tagged snapshots number {len(found)}, expected the one started"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
