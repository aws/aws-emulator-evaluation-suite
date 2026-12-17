"""start-snapshot-smaller-than-ec2-parent-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-smaller-than-ec2-parent-rejected"
GROUP = "snapshot-lineage"
SERVICES = ["ebs", "ec2"]

PARENT_GIB = 2
SNAP_RE = r"snap-[0-9a-f]{17}"


def _denial(call):
    """``(code, message)`` of the refusal; an accepted call raises quoting what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it returned {out!r}")


def _settle(probe, finished, what: str, within_s: float):
    """Probe every 2 s until ``finished``; raise with the last probe once ``within_s`` is spent."""
    cutoff = time.monotonic() + within_s
    while True:
        last = probe()
        if finished(last):
            return last
        if time.monotonic() > cutoff:
            raise AssertionError(f"{what} still {last!r} after {within_s:.0f}s")
        time.sleep(2)


def _snap_state(ec2, snap: str):
    try:
        return ec2.describe_snapshots(SnapshotIds=[snap])["Snapshots"][0]["State"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return None
        raise


def _remove_snapshot(ec2, snap: str, seal=None) -> None:
    """Seal an open direct-API snapshot via ``seal``, wait out pending, then delete."""
    if seal is not None and _snap_state(ec2, snap) == "pending":
        seal()
    if _settle(lambda: _snap_state(ec2, snap), lambda s: s != "pending", snap, 900.0) is None:
        return
    try:
        ec2.delete_snapshot(SnapshotId=snap)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _remove_volume(ec2, vol: str) -> None:
    try:
        ec2.delete_volume(VolumeId=vol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    _settle(lambda: [v["State"] for v in ec2.describe_volumes(
                Filters=[{"Name": "volume-id", "Values": [vol]}])["Volumes"]],
            lambda states: states in ([], ["deleted"]), f"removal of {vol}", 300.0)


def _children(ec2, description: str):
    """Ids of this account's snapshots carrying ``description``, every page read."""
    return sorted(
        s["SnapshotId"]
        for page in ec2.get_paginator("describe_snapshots").paginate(
            OwnerIds=["self"], Filters=[{"Name": "description", "Values": [description]}])
        for s in page["Snapshots"]
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """The EBS direct APIs refuse an incremental snapshot smaller than its EC2-taken parent's
    volume, and accept the same request at the parent's size.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/writesnapshots.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    base = ctx.unique_name("sim2real-xsvc-shrinkchild-")
    marks = [{"Key": "sim2real", "Value": base}]
    child_note = f"{base}-child"

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}],
        )["AvailabilityZones"]
    )
    assert zones, f"no available availability zone in {ctx.region}"
    vol = ec2.create_volume(
        AvailabilityZone=zones[0], Size=PARENT_GIB, VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": marks}],
    )["VolumeId"]
    ctx.on_cleanup(lambda v=vol: _remove_volume(ec2, v))
    _settle(lambda: ec2.describe_volumes(VolumeIds=[vol])["Volumes"][0]["State"],
            lambda s: s == "available", "the parent volume", 300.0)

    parent = ec2.create_snapshot(
        VolumeId=vol, Description=base,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": marks}],
    )["SnapshotId"]
    ctx.on_cleanup(lambda p=parent: _remove_snapshot(ec2, p))
    assert re.fullmatch(SNAP_RE, parent), f"CreateSnapshot returned SnapshotId {parent!r}"
    done = _settle(lambda: _snap_state(ec2, parent), lambda s: s != "pending", "parent", 900.0)
    assert done == "completed", f"the EC2 parent snapshot settled as {done!r}"

    def _start(size: int):
        began = ebs.start_snapshot(
            VolumeSize=size, ParentSnapshotId=parent, Description=child_note, Tags=marks,
        )
        sid = began["SnapshotId"]
        ctx.on_cleanup(lambda s=sid: _remove_snapshot(
            ec2, s, lambda: ebs.complete_snapshot(SnapshotId=s, ChangedBlocksCount=0)))
        return began

    smaller = PARENT_GIB - 1
    got = _denial(lambda: _start(smaller))
    assert got == ("ValidationException", f"Volume size {smaller} is smaller than parent snapshot volume"), (
        f"StartSnapshot below the parent size answered {got!r}"
    )
    left = _children(ec2, child_note)
    assert left == [], f"the refused request left snapshots {left!r}"

    began = _start(PARENT_GIB)
    child = began["SnapshotId"]
    assert (began["Status"], began["VolumeSize"], began["ParentSnapshotId"]) == (
        "pending", PARENT_GIB, parent
    ), (
        f"StartSnapshot at the parent size reported Status={began['Status']!r} "
        f"VolumeSize={began['VolumeSize']!r} ParentSnapshotId={began.get('ParentSnapshotId')!r}"
    )
    listed = _settle(lambda: _children(ec2, child_note), lambda ids: ids == [child],
                     "the accepted child in EC2", 120.0)
    assert listed == [child], f"EC2 lists children {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
