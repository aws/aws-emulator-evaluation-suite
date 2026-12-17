"""snapshot-of-never-written-volume-lists-no-blocks."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-of-never-written-volume-lists-no-blocks"
GROUP = "snapshot-contents"
SERVICES = ["ebs", "ec2"]

SIZE_GIB = 2
VOLUME_ID = r"vol-[0-9a-f]{17}"
SNAPSHOT_ID = r"snap-[0-9a-f]{17}"


def _await(fetch, ok, label: str, budget_s: float):
    """Call ``fetch`` until ``ok`` holds of its answer, pausing 2 s; raise with the answer on expiry."""
    give_up = time.monotonic() + budget_s
    while True:
        got = fetch()
        if ok(got):
            return got
        if time.monotonic() > give_up:
            raise AssertionError(f"{label} never settled within {budget_s:.0f}s: {got!r}")
        time.sleep(2)


def _gone_on(code: str, undo) -> None:
    """Run ``undo``; only ``code`` counts as already gone, anything else raises."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _drop_volume(ec2, vol: str) -> None:
    _gone_on("InvalidVolume.NotFound", lambda: ec2.delete_volume(VolumeId=vol))
    _await(lambda: [v["State"] for v in ec2.describe_volumes(
               Filters=[{"Name": "volume-id", "Values": [vol]}])["Volumes"]],
           lambda states: states in ([], ["deleted"]), f"deletion of {vol}", 300.0)


def _drop_snapshot(ec2, snap: str) -> None:
    """Let the snapshot leave pending, then delete it."""
    def state():
        try:
            return ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return None
            raise

    if _await(state, lambda s: s != "pending", f"{snap} settling", 900.0) is not None:
        _gone_on("InvalidSnapshot.NotFound", lambda: ec2.delete_snapshot(SnapshotId=snap))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A snapshot EC2 takes of a volume nothing ever wrote stores no blocks: the EBS direct APIs list
    an empty block set for it while reporting the volume's full size.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/readsnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-xsvc-blankvol-")
    labels = [{"Key": "sim2real", "Value": tag}]

    zone = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zone, f"{ctx.region} lists no available availability zone"

    vol = ec2.create_volume(
        AvailabilityZone=zone[0], Size=SIZE_GIB, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": labels}],
    )["VolumeId"]
    ctx.on_cleanup(lambda v=vol: _drop_volume(ec2, v))
    assert re.fullmatch(VOLUME_ID, vol), f"CreateVolume returned VolumeId {vol!r}"
    _await(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
           lambda s: s == "available", "the blank volume", 300.0)

    snap = ec2.create_snapshot(
        VolumeId=vol, Description=tag,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": labels}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda s=snap: _drop_snapshot(ec2, s))
    assert re.fullmatch(SNAPSHOT_ID, snap), f"CreateSnapshot returned SnapshotId {snap!r}"
    taken = _await(lambda: ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0],
                   lambda s: s["State"] != "pending", "the blank snapshot", 900.0)
    assert (taken["State"], taken["VolumeId"], taken["VolumeSize"]) == ("completed", vol, SIZE_GIB), (
        f"EC2 reads the snapshot as State={taken['State']!r} VolumeId={taken['VolumeId']!r} "
        f"VolumeSize={taken['VolumeSize']!r}"
    )

    pages, token = [], None
    while True:
        page = ebs.list_snapshot_blocks(SnapshotId=snap, **({"NextToken": token} if token else {}))
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            break
    indexes = [b["BlockIndex"] for p in pages for b in p["Blocks"]]
    assert indexes == [], f"the never-written volume's snapshot lists block indexes {indexes!r}"
    assert (pages[0]["VolumeSize"], pages[0]["BlockSize"]) == (SIZE_GIB, 524288), (
        f"ListSnapshotBlocks reports VolumeSize={pages[0]['VolumeSize']!r} "
        f"BlockSize={pages[0]['BlockSize']!r}; expected the {SIZE_GIB} GiB volume in 512 KiB blocks"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
