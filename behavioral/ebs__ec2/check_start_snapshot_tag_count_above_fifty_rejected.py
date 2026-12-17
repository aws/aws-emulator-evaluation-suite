"""start-snapshot-tag-count-above-fifty-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-tag-count-above-fifty-rejected"
GROUP = "validation"
SERVICES = ["ebs", "ec2"]

_LIMIT = 50


def _tag_set(run_tag: str, count: int) -> list:
    """``count`` distinct tags: the run marker plus numbered keys."""
    rest = [{"Key": f"sim2real-k{i:02d}", "Value": f"v{i:02d}"} for i in range(1, count)]
    return [{"Key": "sim2real", "Value": run_tag}] + rest


def _retire(ebs, ec2, snapshot_id: str) -> None:
    """Seal the pending snapshot, wait for it to settle, then delete it."""
    try:
        ebs.complete_snapshot(SnapshotId=snapshot_id, ChangedBlocksCount=0)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            snaps = ec2.describe_snapshots(SnapshotIds=[snapshot_id])["Snapshots"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
                return
            raise
        if not snaps or snaps[0]["State"] in ("completed", "error"):
            break
        time.sleep(2)
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSnapshot.NotFound":
            raise


def _owned_with_description(ec2, description: str) -> list:
    ids = []
    for page in ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "description", "Values": [description]}]
    ):
        ids.extend(s["SnapshotId"] for s in page["Snapshots"])
    return ids


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartSnapshot accepts at most 50 tags: 50 reach the EC2 snapshot intact, while 51 are refused
    and no snapshot is created.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_StartSnapshot.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    run_tag = ctx.unique_name("t-")

    at_limit = _tag_set(run_tag, _LIMIT)
    kept_desc = ctx.unique_name("sim2real-xsvc-50tags-")
    started = ebs.start_snapshot(VolumeSize=1, Description=kept_desc, Timeout=60, Tags=at_limit)
    kept_id = started["SnapshotId"]
    ctx.on_cleanup(lambda: _retire(ebs, ec2, kept_id))
    assert kept_id.startswith("snap-"), f"snapshot id {kept_id!r}"

    want = {t["Key"]: t["Value"] for t in at_limit}
    deadline = time.monotonic() + 60
    while True:
        snap = ec2.describe_snapshots(SnapshotIds=[kept_id])["Snapshots"][0]
        seen = {t["Key"]: t["Value"] for t in snap.get("Tags", [])}
        if seen == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == want, (
        f"EC2 reports {len(seen)} tags on the 50-tag snapshot; missing "
        f"{sorted(set(want) - set(seen))!r}, extra {sorted(set(seen) - set(want))!r}"
    )

    over_desc = ctx.unique_name("sim2real-xsvc-51tags-")
    try:
        result = ebs.start_snapshot(
            VolumeSize=1, Description=over_desc, Timeout=60, Tags=_tag_set(run_tag, _LIMIT + 1))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda sid=result["SnapshotId"]: _retire(ebs, ec2, sid))
        raise AssertionError(f"StartSnapshot with 51 tags was accepted: {result.get('SnapshotId')!r}")
    assert got == ("ValidationException", "Too many tags specified."), f"StartSnapshot with 51 tags answered {got!r}"
    listed = []
    deadline = time.monotonic() + 60
    while listed != [kept_id] and time.monotonic() < deadline:
        listed = _owned_with_description(ec2, kept_desc)
        if listed != [kept_id]:
            time.sleep(2)
    assert listed == [kept_id], (
        f"the description filter lists {len(listed)} snapshot(s) for the 50-tag snapshot, expected exactly it")
    stray = _owned_with_description(ec2, over_desc)
    assert stray == [], f"the refused 51-tag request left snapshot(s): {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
