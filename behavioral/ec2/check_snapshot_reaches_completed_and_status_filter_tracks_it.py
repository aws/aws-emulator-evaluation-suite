"""snapshot-reaches-completed-and-status-filter-tracks-it."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-reaches-completed-and-status-filter-tracks-it"
GROUP = "ebs-snapshots"
SERVICES = ["ec2"]


def _tagged(resource_type: str, name: str) -> list:
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _unless_missing(read, missing: str):
    """``read()``, or None while the new resource still answers its own ``missing`` code."""
    try:
        return read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return None
        raise


def _refused_after(read, what: str, budget_s: float) -> tuple[str, str]:
    """Repeat ``read`` until it is refused and return the refusal as ``(code, message)``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            value = read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still answered after {budget_s:.0f}s: {value!r}")
        time.sleep(2)


def _snapshot_ids(ec2, filters: list) -> set:
    pages = ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"], Filters=filters)
    return {s["SnapshotId"] for page in pages for s in page["Snapshots"]}


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot of a new volume settles in state completed at 100% progress; the status filter
    then lists it under completed and never under pending, and the delete removes it from the listing.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-snapdone-")
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 120.0))

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"

    volume = ec2.create_volume(AvailabilityZone=zones[0], Size=1, VolumeType="gp3",
                               TagSpecifications=_tagged("volume", name))
    volume_id = volume["VolumeId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_volume(VolumeId=volume_id), "InvalidVolume.NotFound"))
    assert re.fullmatch(r"vol-[0-9a-f]+", volume_id), f"CreateVolume returned an id shaped {volume_id!r}"
    _wait_for(lambda: _unless_missing(
                  lambda: ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]["State"],
                  "InvalidVolume.NotFound"),
              lambda s: s == "available", "the volume becoming available", budget)

    started = ec2.create_snapshot(VolumeId=volume_id, Description=f"{name} snapshot",
                                  TagSpecifications=_tagged("snapshot", name))
    snapshot_id = started["SnapshotId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id),
                             "InvalidSnapshot.NotFound"))
    assert re.fullmatch(r"snap-[0-9a-f]+", snapshot_id), f"CreateSnapshot returned id {snapshot_id!r}"
    assert started["State"] in ("pending", "completed"), (
        f"CreateSnapshot reported state {started['State']!r}"
    )

    final = _wait_for(lambda: _unless_missing(
                          lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"][0],
                          "InvalidSnapshot.NotFound"),
                      lambda s: s is not None and s["State"] == "completed", "the snapshot completing",
                      budget)
    assert final["Progress"] == "100%", f"a completed snapshot reported progress {final['Progress']!r}"
    assert final["VolumeId"] == volume_id, (
        f"the snapshot names source volume {final['VolumeId']!r}, expected the one it was taken of"
    )
    assert final["VolumeSize"] == 1, f"the snapshot of a 1 GiB volume reports {final['VolumeSize']!r} GiB"
    assert final["Encrypted"] == volume["Encrypted"], (
        f"snapshot Encrypted={final['Encrypted']!r} differs from its volume's {volume['Encrypted']!r}"
    )
    assert final["OwnerId"] == ctx.account, "the snapshot is not owned by the calling account"

    own = [{"Name": "tag:Name", "Values": [name]}]
    listed = _wait_for(lambda: _snapshot_ids(ec2, own + [{"Name": "status", "Values": ["completed"]}]),
                       lambda ids: snapshot_id in ids, "the completed snapshot listing", budget)
    assert listed == {snapshot_id}, f"status=completed with the check's tag listed {sorted(listed)!r}"
    pending = _snapshot_ids(ec2, own + [{"Name": "status", "Values": ["pending"]}])
    assert pending == set(), f"status=pending still lists the completed snapshot: {sorted(pending)!r}"
    by_volume = _snapshot_ids(ec2, [{"Name": "volume-id", "Values": [volume_id]}])
    assert by_volume == {snapshot_id}, f"volume-id filter listed {sorted(by_volume)!r}"

    ec2.delete_snapshot(SnapshotId=snapshot_id)
    remaining = _wait_for(lambda: _snapshot_ids(ec2, own), lambda ids: snapshot_id not in ids,
                          "the deleted snapshot leaving the listing", budget)
    assert remaining == set(), f"after the delete the check's tag still lists {sorted(remaining)!r}"
    gone = _refused_after(lambda: ec2.describe_snapshots(SnapshotIds=[snapshot_id]),
                          "describing the deleted snapshot", budget)
    code, message = gone
    assert code == "InvalidSnapshot.NotFound", f"describing the deleted snapshot answered code {code!r}"
    assert message == f"The snapshot '{snapshot_id}' does not exist.", (
        f"describing the deleted snapshot answered message {message!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
