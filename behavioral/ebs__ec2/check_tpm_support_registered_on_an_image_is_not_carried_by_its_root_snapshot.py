"""tpm-support-registered-on-an-image-is-not-carried-by-its-root-snapshot."""

from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tpm-support-registered-on-an-image-is-not-carried-by-its-root-snapshot"
GROUP = "image-from-snapshot"
SERVICES = ["ebs", "ec2"]

_BLOCK_BYTES = 524288
_ROOT_DEVICE = "/dev/xvda"


def _block(marker: bytes) -> bytes:
    return (marker * (_BLOCK_BYTES // len(marker) + 1))[:_BLOCK_BYTES]


def _digest_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = cap_s if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 120.0))


def _snapshot_state(ec2, snapshot_id: str) -> dict:
    return ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]


def _until_completed(ctx, ec2, snapshot_id: str, cap_s: float = 600.0) -> dict:
    """Poll DescribeSnapshots until the snapshot is completed; raise on error or timeout."""
    end = _deadline(ctx, cap_s)
    while True:
        snap = _snapshot_state(ec2, snapshot_id)
        assert snap["State"] != "error", f"snapshot {snapshot_id} went to error: {snap!r}"
        if snap["State"] == "completed":
            return snap
        if time.monotonic() > end:
            raise AssertionError(f"snapshot {snapshot_id} still {snap['State']!r} at the deadline")
        time.sleep(2)


def _drop_snapshot(ctx, ec2, ebs, snapshot_id: str) -> None:
    """Seal a still-open snapshot, wait for it to settle, then delete it; gone already is fine."""
    try:
        state = _snapshot_state(ec2, snapshot_id)["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return
        raise
    if state == "pending":
        ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=0)
        _until_completed(ctx, ec2, snapshot_id, cap_s=300.0)
    for attempt in range(8):
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSnapshot.NotFound":
                return
            # A just-deregistered image can hold its snapshot for a moment.
            if code != "InvalidSnapshot.InUse" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _listed_blocks(ctx, ebs, snapshot_id: str) -> list:
    """ListSnapshotBlocks, polled through the not-found the direct APIs answer while they catch up
    with EC2's completed state."""
    end = _deadline(ctx, 120.0)
    while True:
        try:
            return ebs.list_snapshot_blocks(SnapshotId=snapshot_id)["Blocks"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > end:
                raise
        time.sleep(2)


def _deregister(ec2, image_id: str) -> None:
    try:
        ec2.deregister_image(ImageId=image_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidAMIID.NotFound":
            raise


def _until_available(ctx, ec2, image_id: str, cap_s: float = 300.0) -> dict:
    end = _deadline(ctx, cap_s)
    while True:
        images = ec2.describe_images(ImageIds=[image_id])["Images"]
        if images and images[0]["State"] == "available":
            return images[0]
        assert not images or images[0]["State"] not in ("failed", "error"), images
        if time.monotonic() > end:
            raise AssertionError(f"image {image_id} not available at the deadline: {images!r}")
        time.sleep(2)


def _register(ec2, name: str, snapshot_id: str, **extra) -> str:
    return ec2.register_image(
        Name=name,
        Description="sim2real image registered from a direct-API snapshot",
        Architecture="x86_64",
        VirtualizationType="hvm",
        RootDeviceName=_ROOT_DEVICE,
        EnaSupport=True,
        BlockDeviceMappings=[{
            "DeviceName": _ROOT_DEVICE,
            "Ebs": {"SnapshotId": snapshot_id, "DeleteOnTermination": True, "VolumeType": "gp3"},
        }],
        TagSpecifications=[{"ResourceType": "image", "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        **extra,
    )["ImageId"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """NitroTPM support belongs to the image RegisterImage creates, not to its root snapshot: an image
    registered from the root snapshot of a TpmSupport v2.0 image without TpmSupport has none.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    started = ebs.start_snapshot(
        VolumeSize=1,
        Description="sim2real root snapshot for NitroTPM images",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        Timeout=60,
    )
    snapshot_id = started["SnapshotId"]
    ctx.on_cleanup(lambda sid=snapshot_id: _drop_snapshot(ctx, ec2, ebs, sid))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"StartSnapshot returned SnapshotId {snapshot_id!r}"

    data = _block(b"nitrotpm-root-block;")
    ebs.put_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=0, BlockData=data, DataLength=_BLOCK_BYTES,
        Checksum=_digest_b64(data), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=1)
    _until_completed(ctx, ec2, snapshot_id)

    tpm_image = _register(ec2, ctx.unique_name("sim2real-xsvc-tpm-"), snapshot_id,
                          BootMode="uefi", TpmSupport="v2.0")
    ctx.on_cleanup(lambda iid=tpm_image: _deregister(ec2, iid))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", tpm_image), f"RegisterImage returned ImageId {tpm_image!r}"
    tpm_view = _until_available(ctx, ec2, tpm_image)
    assert tpm_view.get("TpmSupport") == "v2.0", (
        f"an image registered with TpmSupport v2.0 reads back {tpm_view.get('TpmSupport')!r}"
    )
    assert tpm_view.get("BootMode") == "uefi", f"its BootMode reads {tpm_view.get('BootMode')!r}"
    root = [m for m in tpm_view["BlockDeviceMappings"] if m["DeviceName"] == _ROOT_DEVICE]
    assert len(root) == 1 and root[0]["Ebs"]["SnapshotId"] == snapshot_id, (
        f"the NitroTPM image's root mapping is {tpm_view['BlockDeviceMappings']!r}, "
        "not the snapshot it was registered from"
    )

    # Re-register the NitroTPM image's own root snapshot, as read back from that image.
    plain_image = _register(ec2, ctx.unique_name("sim2real-xsvc-plain-"),
                            root[0]["Ebs"]["SnapshotId"], BootMode="uefi")
    ctx.on_cleanup(lambda iid=plain_image: _deregister(ec2, iid))
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", plain_image), f"RegisterImage returned ImageId {plain_image!r}"
    assert plain_image != tpm_image, f"two registrations both returned ImageId {plain_image!r}"
    plain_view = _until_available(ctx, ec2, plain_image)
    assert "TpmSupport" not in plain_view, (
        f"an image registered without TpmSupport from a NitroTPM image's root snapshot reads "
        f"TpmSupport {plain_view.get('TpmSupport')!r}"
    )
    assert plain_view.get("BootMode") == "uefi", f"its BootMode reads {plain_view.get('BootMode')!r}"

    tpm_attr = ec2.describe_image_attribute(ImageId=tpm_image, Attribute="tpmSupport")
    plain_attr = ec2.describe_image_attribute(ImageId=plain_image, Attribute="tpmSupport")
    assert tpm_attr.get("TpmSupport", {}).get("Value") == "v2.0", (
        f"DescribeImageAttribute tpmSupport of the NitroTPM image is {tpm_attr.get('TpmSupport')!r}"
    )
    assert not plain_attr.get("TpmSupport", {}).get("Value"), (
        f"DescribeImageAttribute tpmSupport of the plain image is {plain_attr.get('TpmSupport')!r}"
    )

    # The snapshot both images share still holds exactly the block written to it.
    listed = _listed_blocks(ctx, ebs, snapshot_id)
    indexes = [b["BlockIndex"] for b in listed]
    assert indexes == [0], f"the shared root snapshot lists blocks {indexes!r}, not only the written [0]"
    got = ebs.get_snapshot_block(
        SnapshotId=snapshot_id, BlockIndex=0, BlockToken=listed[0]["BlockToken"]
    )
    body = got["BlockData"].read()
    assert hashlib.sha256(body).digest() == hashlib.sha256(data).digest(), (
        f"block 0 of the shared root snapshot changed: {len(body)} bytes, first {body[:24]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
