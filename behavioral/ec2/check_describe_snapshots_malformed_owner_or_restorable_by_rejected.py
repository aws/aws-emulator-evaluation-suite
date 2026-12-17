"""describe-snapshots-malformed-owner-or-restorable-by-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-snapshots-malformed-owner-or-restorable-by-rejected"
GROUP = "snapshot-listing"
SERVICES = ["ec2"]

_BAD_OWNER = "not-an-owner"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _wait_for(read, done, what: str, ctx, cap_s: float = 600.0):
    """Poll ``read()`` until ``done`` holds on its result; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    deadline = time.monotonic() + cap
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {cap:.0f}s; last read {last!r}")
        time.sleep(2)


def _listed(ec2, snapshot_id: str, **scope) -> list[str]:
    """Snapshot ids DescribeSnapshots returns for this snapshot under ``scope``."""
    pages = ec2.get_paginator("describe_snapshots").paginate(
        Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}], **scope
    )
    return [s["SnapshotId"] for page in pages for s in page["Snapshots"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeSnapshots refuses an owner or restorable-by value that is neither an account id nor
    an alias with InvalidUserID.Malformed, even beside a valid owner, while self and the account
    id itself list the caller's own snapshot.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSnapshots.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
    """
    ec2 = ctx.client("ec2")
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reports no available availability zone"

    name = ctx.unique_name("sim2real-snapowner-")
    volume_id = ec2.create_volume(
        AvailabilityZone=zones[0],
        Size=1,
        VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}],
    )["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"CreateVolume must return a vol- id, got {volume_id!r}"
    _wait_for(
        lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
        lambda s: s == "available",
        "volume available",
        ctx,
    )

    snapshot_id = ec2.create_snapshot(
        VolumeId=volume_id,
        Description=name,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "sim2real", "Value": "1"}, {"Key": "Name", "Value": name}]}],
    )["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id), "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"CreateSnapshot must return a snap- id, got {snapshot_id!r}"
    _wait_for(
        lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0]["State"],
        lambda s: s == "completed",
        "snapshot completed",
        ctx,
    )

    # Controls: the alias self and the caller's own account id are valid owner values.
    by_alias = _listed(ec2, snapshot_id, OwnerIds=["self"])
    assert by_alias == [snapshot_id], f"OwnerIds=['self'] must list the own snapshot, got {by_alias!r}"
    by_account = _listed(ec2, snapshot_id, OwnerIds=[ctx.account])
    assert by_account == [snapshot_id], f"OwnerIds=[own account] must list the own snapshot, got {by_account!r}"

    want = ("InvalidUserID.Malformed", f'Invalid user id: "{_BAD_OWNER}"')

    got = _refusal(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id], OwnerIds=[_BAD_OWNER]))
    assert got == want, f"a malformed owner must be refused as {want!r}, got {got!r}"

    # One malformed value refuses the whole request, not just its own entry.
    got = _refusal(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id], OwnerIds=["self", _BAD_OWNER]))
    assert got == want, f"a malformed owner beside self must still be refused as {want!r}, got {got!r}"

    # Control: the alias self is a valid restorable-by value; it answers rather than refusing.
    restorable = ec2.describe_snapshots(SnapshotIds=[snapshot_id], RestorableByUserIds=["self"])["Snapshots"]
    restorable_ids = [s["SnapshotId"] for s in restorable]
    assert restorable_ids == [snapshot_id], (
        f"RestorableByUserIds=['self'] must list the own snapshot, got {restorable_ids!r}"
    )

    got = _refusal(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id], RestorableByUserIds=[_BAD_OWNER]))
    assert got == want, f"a malformed restorable-by value must be refused as {want!r}, got {got!r}"

    # The refusals changed nothing: the snapshot still lists under the valid owner.
    after = _listed(ec2, snapshot_id, OwnerIds=["self"])
    assert after == [snapshot_id], f"after the refusals the own snapshot must still list, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
