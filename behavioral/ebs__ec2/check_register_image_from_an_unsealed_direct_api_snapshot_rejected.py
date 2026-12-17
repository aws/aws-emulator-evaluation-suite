"""register-image-from-an-unsealed-direct-api-snapshot-rejected."""

from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-image-from-an-unsealed-direct-api-snapshot-rejected"
GROUP = "image-from-snapshot"
SERVICES = ["ebs", "ec2"]

_SIZE = 524288
_ROOT = "/dev/sda1"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _await_sealed(ctx, ec2, sid: str, cap_s: float = 600.0) -> dict:
    """DescribeSnapshots until ``sid`` is completed; error or the deadline raises."""
    left = ctx.time_left()
    left = cap_s if left is None else left
    stop = time.monotonic() + max(5.0, min(cap_s, left - 120.0))
    while True:
        snap = ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]
        assert snap["State"] != "error", f"{sid} reached error: {snap!r}"
        if snap["State"] == "completed":
            return snap
        if time.monotonic() > stop:
            raise AssertionError(f"{sid} still {snap['State']!r} when the wait ran out")
        time.sleep(2)


def _discard_snapshot(ctx, ec2, ebs, sid: str) -> None:
    """Seal ``sid`` if the check left it open, then delete it; an absent snapshot is done."""
    try:
        state = ec2.describe_snapshots(SnapshotIds=[sid])["Snapshots"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return
        raise
    if state == "pending":
        ebs.complete_snapshot(SnapshotId=sid, ChangedBlocksCount=1)
        _await_sealed(ctx, ec2, sid, cap_s=300.0)
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=sid)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            # Deregistering the image that uses it can hold the snapshot briefly.
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _unregister(ec2, image_id: str) -> None:
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise


def _image_args(name: str, sid: str) -> dict:
    return {
        "Name": name,
        "Architecture": "x86_64",
        "VirtualizationType": "hvm",
        "RootDeviceName": _ROOT,
        "BlockDeviceMappings": [{"DeviceName": _ROOT, "Ebs": {"SnapshotId": sid, "DeleteOnTermination": True}}],
        "TagSpecifications": [{"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    }


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterImage refuses IncorrectInstanceState for a root snapshot EBS direct APIs started but
    never completed, and registers nothing; once CompleteSnapshot seals it, the identical RegisterImage succeeds.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    sid = ebs.start_snapshot(
        VolumeSize=1, Description="sim2real snapshot left open before registration",
        Tags=[{"Key": "sim2real", "Value": CHECK}], Timeout=60,
    )["SnapshotId"]
    ctx.on_cleanup(lambda s=sid: _discard_snapshot(ctx, ec2, ebs, s))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", sid), f"StartSnapshot returned SnapshotId {sid!r}"
    blob = (b"unsealed-root;" * (_SIZE // 14 + 1))[:_SIZE]
    ebs.put_snapshot_block(
        SnapshotId=sid, BlockIndex=0, BlockData=blob, DataLength=_SIZE,
        Checksum=base64.b64encode(hashlib.sha256(blob).digest()).decode(), ChecksumAlgorithm="SHA256",
    )

    name = ctx.unique_name("sim2real-xsvc-open-")
    got = _refusal(lambda: ec2.register_image(**_image_args(name, sid)))
    # AWS's message drops the quote that would close the snapshot id.
    assert got == ("IncorrectInstanceState", f"Snapshot '{sid} is not 'completed'"), (
        f"RegisterImage on an open snapshot answered {got!r}"
    )
    stray = [i["ImageId"] for i in ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "name", "Values": [name]}])["Images"]]
    for image_id in stray:
        ctx.on_cleanup(lambda iid=image_id: _unregister(ec2, iid))
    assert stray == [], f"the refused RegisterImage still left images {stray!r}"

    ebs.complete_snapshot(SnapshotId=sid, ChangedBlocksCount=1)
    _await_sealed(ctx, ec2, sid)
    image_id = ec2.register_image(**_image_args(name, sid))["ImageId"]
    ctx.on_cleanup(lambda iid=image_id: _unregister(ec2, iid))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image_id), f"RegisterImage returned ImageId {image_id!r}"
    seen = ec2.describe_images(ImageIds=[image_id])["Images"]
    assert len(seen) == 1 and seen[0]["Name"] == name, f"DescribeImages of the new image gave {seen!r}"
    mapped = {m["DeviceName"]: m.get("Ebs", {}).get("SnapshotId") for m in seen[0]["BlockDeviceMappings"]}
    assert mapped.get(_ROOT) == sid, f"the sealed image maps {mapped!r}, not {_ROOT} to its snapshot"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
