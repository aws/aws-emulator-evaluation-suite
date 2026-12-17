"""associate-kms-key-id-adds-a-second-key-without-re-encrypting-the-snapshot."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-kms-key-id-adds-a-second-key-without-re-encrypting-the-snapshot"
GROUP = "ebs-encryption"
SERVICES = ["ec2"]


def _undo(fn, *not_found):
    """A cleanup running ``fn`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _retire_key(kms, key_id):
    """Schedule the key's deletion; a key already pending deletion is accepted only on read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _wait_for(read, done, what, budget_s=600.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        assert time.monotonic() < deadline, f"{what} not reached in {budget_s} s; last {value!r}"
        time.sleep(2)


def _delete_volume(ec2, volume_id):
    ec2.delete_volume(VolumeId=volume_id)
    _wait_for(lambda: ec2.describe_volumes(
        Filters=[{"Name": "volume-id", "Values": [volume_id]}])["Volumes"],
        lambda v: not v or v[0]["State"] == "deleted", f"volume {volume_id} deleted", 300.0)


def _delete_snapshot(ec2, snapshot_id):
    ec2.delete_snapshot(SnapshotId=snapshot_id)
    _wait_for(lambda: ec2.describe_snapshots(
        Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}])["Snapshots"],
        lambda s: not s, f"snapshot {snapshot_id} deleted", 300.0)


def _snapshot(ec2, snapshot_id):
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


def _associated(snap):
    return sorted(k.get("KmsKeyId") for k in snap.get("AssociatedKmsKeys", []))


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """AssociateKmsKeyId lists a second customer key on an encrypted snapshot while its KmsKeyId
    stays the encrypting key; the encrypting key is refused, a repeat is listed once, and
    DisassociateKmsKeyId removes the association.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    keys = {}
    for label in ("encrypting", "associated"):
        meta = kms.create_key(
            Description=f"sim2real {CHECK} {label}",
            Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        )["KeyMetadata"]
        ctx.on_cleanup(lambda k=meta["KeyId"]: _retire_key(kms, k))
        key_arn = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
        assert re.fullmatch(key_arn, meta["Arn"] or ""), (
            f"the {label} key's Arn is not a key ARN in this account and region: {meta['Arn']!r}"
        )
        keys[label] = meta["Arn"]
    assert keys["encrypting"] != keys["associated"], "two CreateKey calls answered the same ARN"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region reported no available availability zone"
    vol = ec2.create_volume(
        AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
        Encrypted=True, KmsKeyId=keys["encrypting"],
        TagSpecifications=[{"ResourceType": "volume", "Tags": marker}],
    )["VolumeId"]
    ctx.on_cleanup(_undo(lambda: _delete_volume(ec2, vol), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{17}", vol or ""), f"CreateVolume answered VolumeId {vol!r}"
    _wait_for(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
              lambda s: s == "available", f"volume {vol} available", 300.0)

    snap_id = ec2.create_snapshot(
        VolumeId=vol, Description=f"sim2real {CHECK}",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marker}],
    )["SnapshotId"]
    ctx.on_cleanup(_undo(lambda: _delete_snapshot(ec2, snap_id), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{17}", snap_id or ""), (
        f"CreateSnapshot answered SnapshotId {snap_id!r}"
    )
    first = _wait_for(lambda: _snapshot(ec2, snap_id), lambda s: s["State"] == "completed",
                      f"snapshot {snap_id} completed")
    assert first["Encrypted"] is True, f"the snapshot reads Encrypted={first['Encrypted']!r}"
    assert first.get("KmsKeyId") == keys["encrypting"], (
        f"the snapshot's KmsKeyId is {first.get('KmsKeyId')!r}, not the encrypting key"
    )
    assert _associated(first) == [], f"a new snapshot lists associated keys {_associated(first)}"

    ok = ec2.associate_kms_key_id(SnapshotId=snap_id, KmsKeyId=keys["associated"])
    assert ok.get("Return") is True, f"AssociateKmsKeyId answered {ok.get('Return')!r}"
    after = _wait_for(lambda: _snapshot(ec2, snap_id),
                      lambda s: _associated(s) == [keys["associated"]], "the association listed")
    assert after.get("KmsKeyId") == keys["encrypting"], (
        f"after the association the snapshot's KmsKeyId is {after.get('KmsKeyId')!r}"
    )
    assert after["Encrypted"] is True and after["State"] == "completed", (
        f"after the association the snapshot reads Encrypted={after['Encrypted']!r} "
        f"State={after['State']!r}"
    )

    own = _refusal(lambda: ec2.associate_kms_key_id(SnapshotId=snap_id,
                                                    KmsKeyId=keys["encrypting"]))
    want = ("OperationNotPermitted",
            f"{keys['encrypting']} is the primary key. It cannot also be an additional "
            "encryption key.")
    assert own == want, f"associating the encrypting key gave {own!r}, expected {want!r}"
    # A repeat of the same association is accepted and leaves one entry, not two.
    twice = ec2.associate_kms_key_id(SnapshotId=snap_id, KmsKeyId=keys["associated"])
    assert twice.get("Return") is True, f"repeating the association answered {twice!r}"
    unchanged = _snapshot(ec2, snap_id)
    assert _associated(unchanged) == [keys["associated"]], (
        f"after the refusal and the repeat the associated keys are {_associated(unchanged)}"
    )

    off = ec2.disassociate_kms_key_id(SnapshotId=snap_id, KmsKeyId=keys["associated"])
    assert off.get("Return") is True, f"DisassociateKmsKeyId answered {off.get('Return')!r}"
    cleared = _wait_for(lambda: _snapshot(ec2, snap_id), lambda s: _associated(s) == [],
                        "the association removed")
    assert cleared.get("KmsKeyId") == keys["encrypting"], (
        f"after disassociation the snapshot's KmsKeyId is {cleared.get('KmsKeyId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
