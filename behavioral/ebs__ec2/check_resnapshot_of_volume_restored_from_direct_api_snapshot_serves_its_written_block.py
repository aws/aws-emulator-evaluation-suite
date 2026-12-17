"""resnapshot-of-volume-restored-from-direct-api-snapshot-serves-its-written-block."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resnapshot-of-volume-restored-from-direct-api-snapshot-serves-its-written-block"
GROUP = "snapshot-lineage"
SERVICES = ["ebs", "ec2"]

BLOCK_BYTES = 524288
WRITTEN_INDEX = 6
SNAP_ID = r"snap-[0-9a-f]{8,17}"
VOL_ID = r"vol-[0-9a-f]{8,17}"


def _payload(seed: str) -> bytes:
    """One 512 KiB block whose bytes follow from the run's own name."""
    digest = hashlib.sha256(seed.encode()).digest()
    return (digest * (BLOCK_BYTES // len(digest) + 1))[:BLOCK_BYTES]


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _until(read, ready, what: str, cap_s: float):
    """Read, then every 2 s, until ``ready(answer)``; raise with the last answer past ``cap_s``."""
    stop = time.monotonic() + cap_s
    while True:
        answer = read()
        if ready(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: still {answer!r} after {cap_s:.0f}s")
        time.sleep(2)


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _snapshot_states(ec2, snapshot_id: str) -> list:
    found = ec2.describe_snapshots(Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}])
    return [s["State"] for s in found["Snapshots"]]


def _volume_states(ec2, volume_id: str) -> list:
    found = ec2.describe_volumes(Filters=[{"Name": "volume-id", "Values": [volume_id]}])
    return [v["State"] for v in found["Volumes"]]


def _remove_snapshot(ec2, snapshot_id: str) -> None:
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _remove_volume(ec2, volume_id: str) -> None:
    """Delete the volume and wait until it no longer lists, so its source outlives it."""
    try:
        ec2.delete_volume(VolumeId=volume_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVolume.NotFound":
            raise
    _until(lambda: _volume_states(ec2, volume_id), lambda s: s in ([], ["deleted"]),
           f"deletion of {volume_id}", 240.0)


def _direct_blocks(ebs, snapshot_id: str):
    """Every block the direct APIs list for the snapshot, or None while they do not serve it yet."""
    blocks, token = [], None
    try:
        while True:
            kwargs = {"SnapshotId": snapshot_id}
            if token:
                kwargs["NextToken"] = token
            page = ebs.list_snapshot_blocks(**kwargs)
            blocks.extend(page.get("Blocks", []))
            token = page.get("NextToken")
            if not token:
                return blocks
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _changes(ebs, first: str, second: str):
    """ListChangedBlocks between two snapshots, or the refusal's text while it does not serve."""
    try:
        return ebs.list_changed_blocks(FirstSnapshotId=first, SecondSnapshotId=second)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return exc.response["Error"]["Message"]
        raise


def _usable_zone(ec2) -> str:
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"
    return zones[0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A block written through the EBS direct APIs survives an EC2 restore to a volume and an EC2
    snapshot of that volume: the new snapshot lists and serves the same bytes, unchanged from its
    source.
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-resnap-")
    tag = [{"Key": "sim2real", "Value": name}]
    data = _payload(name)

    started = ebs.start_snapshot(VolumeSize=1, Description=name, Tags=tag, ClientToken=name)
    source = started["SnapshotId"]
    ctx.on_cleanup(lambda sid=source: _remove_snapshot(ec2, sid))
    assert re.fullmatch(SNAP_ID, source), f"StartSnapshot id has an unexpected form: {source!r}"

    ebs.put_snapshot_block(
        SnapshotId=source, BlockIndex=WRITTEN_INDEX, BlockData=data, DataLength=BLOCK_BYTES,
        Checksum=_b64_sha256(data), ChecksumAlgorithm="SHA256",
    )
    ebs.complete_snapshot(SnapshotId=source, ChangedBlocksCount=1)
    _until(lambda: _snapshot_states(ec2, source), lambda s: s == ["completed"],
           f"completion of {source}", _cap(ctx, 600.0))

    created = ec2.create_volume(
        SnapshotId=source, AvailabilityZone=_usable_zone(ec2), VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": tag}],
    )
    volume = created["VolumeId"]
    ctx.on_cleanup(lambda vid=volume: _remove_volume(ec2, vid))
    assert re.fullmatch(VOL_ID, volume), f"CreateVolume id has an unexpected form: {volume!r}"
    _until(lambda: _volume_states(ec2, volume), lambda s: s == ["available"],
           f"{volume} becoming available", _cap(ctx, 300.0))
    restored = ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]
    assert (restored["SnapshotId"], restored["Size"]) == (source, 1), (
        f"restored volume reports source {restored['SnapshotId']!r} and size {restored['Size']!r}"
    )

    taken = ec2.create_snapshot(
        VolumeId=volume, Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": tag}],
    )
    copy = taken["SnapshotId"]
    ctx.on_cleanup(lambda sid=copy: _remove_snapshot(ec2, sid))
    assert re.fullmatch(SNAP_ID, copy), f"CreateSnapshot id has an unexpected form: {copy!r}"
    _until(lambda: _snapshot_states(ec2, copy), lambda s: s == ["completed"],
           f"completion of {copy}", _cap(ctx, 900.0))
    described = ec2.describe_snapshots(SnapshotIds=[copy])["Snapshots"][0]
    assert (described["VolumeId"], described["VolumeSize"]) == (volume, 1), (
        f"EC2 snapshot reports volume {described['VolumeId']!r}, size {described['VolumeSize']!r}"
    )

    blocks = _until(lambda: _direct_blocks(ebs, copy), lambda b: b is not None,
                    f"direct-API listing of {copy}", _cap(ctx, 120.0))
    assert [b["BlockIndex"] for b in blocks] == [WRITTEN_INDEX], (
        f"the EC2 snapshot lists blocks {[b['BlockIndex'] for b in blocks]!r}, "
        f"expected only [{WRITTEN_INDEX}]"
    )
    served = ebs.get_snapshot_block(
        SnapshotId=copy, BlockIndex=WRITTEN_INDEX, BlockToken=blocks[0]["BlockToken"]
    )
    body = served["BlockData"].read()
    assert body == data, (
        f"block {WRITTEN_INDEX} of the EC2 snapshot differs from the written bytes: "
        f"{len(body)} bytes, sha256 {hashlib.sha256(body).hexdigest()!r}"
    )
    assert served["Checksum"] == _b64_sha256(data), (
        f"served checksum {served['Checksum']!r} does not match the written block"
    )

    changed = _until(lambda: _changes(ebs, source, copy), lambda c: isinstance(c, dict),
                     f"changed blocks from {source} to {copy}", _cap(ctx, 120.0))
    assert changed.get("ChangedBlocks") == [], (
        f"the restored volume's snapshot reports changed blocks against its source: "
        f"{[c['BlockIndex'] for c in changed.get('ChangedBlocks', [])]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
