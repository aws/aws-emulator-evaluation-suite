"""describe-snapshots-small-pages-concatenate-to-the-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-snapshots-small-pages-concatenate-to-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_VOLUMES = 6


def _gone(fn, *not_found):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _wait(read, done, *, budget_s, what):
    """Poll ``read`` every 2 s until ``done`` holds; raise naming the last value on timeout."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s: last {value!r}")
        time.sleep(2)


def _drop_snapshot(ec2, snapshot_id):
    _wait(
        lambda: [s["State"] for s in ec2.describe_snapshots(
            Filters=[{"Name": "snapshot-id", "Values": [snapshot_id]}], OwnerIds=["self"]
        )["Snapshots"]],
        lambda states: not states or states[0] != "pending",
        budget_s=300,
        what=f"snapshot {snapshot_id} leaving pending",
    )
    _gone(lambda: ec2.delete_snapshot(SnapshotId=snapshot_id), "InvalidSnapshot.NotFound")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeSnapshots paged five at a time yields pages whose concatenation is exactly the
    unpaged filtered listing: every snapshot once, none twice, no page over MaxResults."""
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-snappage-")
    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )[0]
    run_tag = [{"Key": "sim2real", "Value": marker}]

    made = []
    for n in range(_VOLUMES):
        volume_id = ec2.create_volume(
            AvailabilityZone=zone, Size=1, VolumeType="gp3",
            TagSpecifications=[{"ResourceType": "volume", "Tags": run_tag}],
        )["VolumeId"]
        ctx.on_cleanup(
            lambda v=volume_id: _gone(lambda: ec2.delete_volume(VolumeId=v), "InvalidVolume.NotFound")
        )
        assert re.fullmatch(r"vol-[0-9a-f]{8,17}", volume_id), f"volume id shape: {volume_id!r}"
        _wait(
            lambda v=volume_id: ec2.describe_volumes(VolumeIds=[v])["Volumes"][0]["State"],
            lambda s: s == "available",
            budget_s=120,
            what=f"volume {volume_id}",
        )
        # One snapshot per volume: CreateSnapshot is rate-limited per source volume.
        snapshot_id = ec2.create_snapshot(
            VolumeId=volume_id,
            Description=f"{marker} {n}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": run_tag}],
        )["SnapshotId"]
        ctx.on_cleanup(lambda s=snapshot_id: _drop_snapshot(ec2, s))
        assert re.fullmatch(r"snap-[0-9a-f]{8,17}", snapshot_id), f"snapshot id shape: {snapshot_id!r}"
        made.append(snapshot_id)

    own = set(made)
    flt = [{"Name": "tag:sim2real", "Values": [marker]}]
    unpaged = _wait(
        lambda: ec2.describe_snapshots(OwnerIds=["self"], Filters=flt)["Snapshots"],
        lambda snaps: {s["SnapshotId"] for s in snaps} == own and all(s["State"] == "completed" for s in snaps),
        budget_s=600,
        what="the tagged snapshots reaching completed",
    )
    unpaged_ids = sorted(s["SnapshotId"] for s in unpaged)
    assert len(unpaged_ids) == len(made), f"unpaged listing repeats a snapshot: {unpaged_ids!r}"

    pages = []
    token = None
    for _ in range(20):
        kwargs = {"OwnerIds": ["self"], "Filters": flt, "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_snapshots(**kwargs)
        pages.append([s["SnapshotId"] for s in resp["Snapshots"]])
        token = resp.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(f"DescribeSnapshots kept returning NextToken after 20 pages: {pages!r}")

    sizes = [len(p) for p in pages]
    assert all(n <= _PAGE for n in sizes), f"a page exceeded MaxResults={_PAGE}: sizes {sizes!r}"
    assert len(pages) >= 2, (
        f"{len(made)} matching snapshots fit in one page of {_PAGE}: sizes {sizes!r}"
    )
    flat = [sid for page in pages for sid in page]
    assert len(flat) == len(set(flat)), f"a snapshot appeared on two pages: {pages!r}"
    assert sorted(flat) == unpaged_ids, (
        f"paged ids {sorted(flat)!r} differ from the unpaged listing {unpaged_ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
