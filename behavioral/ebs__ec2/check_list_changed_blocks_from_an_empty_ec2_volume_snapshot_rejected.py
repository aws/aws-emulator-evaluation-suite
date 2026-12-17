"""list-changed-blocks-from-an-empty-ec2-volume-snapshot-rejected."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-changed-blocks-from-an-empty-ec2-volume-snapshot-rejected"
GROUP = "snapshot-lineage"
SERVICES = ["ebs", "ec2"]

BLOCK_BYTES = 524288
CHILD_INDEX = 9
GRANDCHILD_INDEX = 17
SNAP_ID = r"snap-[0-9a-f]{8,17}"
VOL_ID = r"vol-[0-9a-f]{8,17}"


def _fill(seed: str) -> bytes:
    word = hashlib.sha256(seed.encode()).digest()
    return (word * (BLOCK_BYTES // len(word) + 1))[:BLOCK_BYTES]


def _sum_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _await(read, good, label: str, cap_s: float):
    """Read, then every 2 s, until ``good``; past ``cap_s`` raise with what was last read."""
    deadline = time.monotonic() + cap_s
    while True:
        result = read()
        if good(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: last read {result!r} after {cap_s:.0f}s")
        time.sleep(2)


def _bounded(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _snapshot_state(ec2, snapshot_id: str) -> list:
    rows = ec2.describe_snapshots(Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}])
    return [s["State"] for s in rows["Snapshots"]]


def _volume_state(ec2, volume_id: str) -> list:
    rows = ec2.describe_volumes(Filters=[{"Name": "volume-id", "Values": [volume_id]}])
    return [v["State"] for v in rows["Volumes"]]


def _unsnapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _unvolume(ec2, volume_id: str) -> None:
    """Delete the volume and wait until it has left the listing."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _await(lambda: _volume_state(ec2, volume_id), lambda s: s in ([], ["deleted"]),
           f"deletion of {volume_id}", 240.0)


def _served(call):
    """The direct-API answer, or None while the direct APIs report the snapshot as not found."""
    try:
        return call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _refusal(call):
    """(code, message) of a refused direct-API call; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _first_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region lists no available availability zone"
    return zones[0]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChangedBlocks refuses an EC2 snapshot of a never-written volume as its first snapshot,
    even beside a direct-API child of it, while the same call from that written child to its own
    child succeeds; the child itself lists and serves the one block it wrote.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-ec2parent-")
    tag = [{"Key": "sim2real", "Value": name}]
    data = _fill("child:" + name)
    later = _fill("grandchild:" + name)

    vol = ec2.create_volume(
        Size=1, AvailabilityZone=_first_zone(ec2), VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )["VolumeId"]
    ctx.on_cleanup(lambda vid=vol: _unvolume(ec2, vid))
    assert re.fullmatch(VOL_ID, vol), f"unexpected volume id form: {vol!r}"
    _await(lambda: _volume_state(ec2, vol), lambda s: s == ["available"],
           f"{vol} becoming available", _bounded(ctx, 300.0))

    parent = ec2.create_snapshot(
        VolumeId=vol, Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=parent: _unsnapshot(ec2, sid))
    assert re.fullmatch(SNAP_ID, parent), f"unexpected snapshot id form: {parent!r}"
    _await(lambda: _snapshot_state(ec2, parent), lambda s: s == ["completed"],
           f"completion of {parent}", _bounded(ctx, 900.0))

    child = ebs.start_snapshot(
        VolumeSize=1, ParentSnapshotId=parent, Description=name, Tags=tag, ClientToken=name,
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=child: _unsnapshot(ec2, sid))
    assert re.fullmatch(SNAP_ID, child) and child != parent, f"unexpected child id: {child!r}"
    ebs.put_snapshot_block(
        SnapshotId=child, BlockIndex=CHILD_INDEX, BlockData=data, DataLength=BLOCK_BYTES,
        Checksum=_sum_b64(data), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=child, ChangedBlocksCount=1)
    _await(lambda: _snapshot_state(ec2, child), lambda s: s == ["completed"],
           f"completion of {child}", _bounded(ctx, 600.0))

    parent_blocks = _await(lambda: _served(lambda: ebs.list_snapshot_blocks(SnapshotId=parent)),
                           lambda r: r is not None, f"direct-API listing of {parent}",
                           _bounded(ctx, 120.0))
    assert parent_blocks["Blocks"] == [], (
        f"the blank volume's snapshot lists blocks: {parent_blocks['Blocks']!r}"
    )

    got = _await(
        lambda: _refusal(lambda: ebs.list_changed_blocks(
            FirstSnapshotId=parent, SecondSnapshotId=child)),
        lambda r: r[0] != "ResourceNotFoundException",
        f"changed blocks from {parent} to {child}", _bounded(ctx, 120.0),
    )
    assert got == ("ValidationException", f"Snapshot ({parent}) is empty"), (
        f"ListChangedBlocks from the empty EC2 snapshot answered {got!r}"
    )

    listed = _await(lambda: _served(lambda: ebs.list_snapshot_blocks(SnapshotId=child)),
                    lambda r: r is not None, f"direct-API listing of {child}", _bounded(ctx, 120.0))
    rows = listed["Blocks"]
    assert [r["BlockIndex"] for r in rows] == [CHILD_INDEX], (
        f"the child lists blocks {[r['BlockIndex'] for r in rows]!r}, expected [{CHILD_INDEX}]"
    )
    body = ebs.get_snapshot_block(
        SnapshotId=child, BlockIndex=CHILD_INDEX, BlockToken=rows[0]["BlockToken"]
    )["BlockData"].read()
    assert body == data, (
        f"the child served {len(body)} bytes, sha256 {hashlib.sha256(body).hexdigest()!r}, "
        f"not the block it wrote"
    )

    grandchild = ebs.start_snapshot(
        VolumeSize=1, ParentSnapshotId=child, Description=name, Tags=tag,
        ClientToken=name + "-g",
    )["SnapshotId"]
    ctx.on_cleanup(lambda sid=grandchild: _unsnapshot(ec2, sid))
    assert re.fullmatch(SNAP_ID, grandchild) and grandchild not in (parent, child), (
        f"unexpected grandchild id: {grandchild!r}"
    )
    ebs.put_snapshot_block(
        SnapshotId=grandchild, BlockIndex=GRANDCHILD_INDEX, BlockData=later,
        DataLength=BLOCK_BYTES, Checksum=_sum_b64(later), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=grandchild, ChangedBlocksCount=1)
    _await(lambda: _snapshot_state(ec2, grandchild), lambda s: s == ["completed"],
           f"completion of {grandchild}", _bounded(ctx, 600.0))

    diff = _await(
        lambda: _served(lambda: ebs.list_changed_blocks(
            FirstSnapshotId=child, SecondSnapshotId=grandchild)),
        lambda r: r is not None, f"changed blocks from {child} to {grandchild}",
        _bounded(ctx, 120.0),
    )
    changed = [r["BlockIndex"] for r in diff["ChangedBlocks"]]
    assert changed == [GRANDCHILD_INDEX], (
        f"ListChangedBlocks from the written child reports blocks {changed!r}, "
        f"expected [{GRANDCHILD_INDEX}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
