"""start-snapshot-reserved-aws-tag-prefix-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-reserved-aws-tag-prefix-rejected"
GROUP = "validation"
SERVICES = ["ebs", "ec2"]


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
    """A StartSnapshot tag key in the reserved aws: prefix is refused and creates no snapshot, while the
    same key without the prefix reaches the EC2 snapshot.

    Reference: https://docs.aws.amazon.com/ebs/latest/APIReference/API_Tag.html
    """
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")
    suffix = ctx.unique_name("purpose-")
    value = ctx.unique_name("v-")

    legal_desc = ctx.unique_name("sim2real-xsvc-plainkey-")
    legal_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": suffix, "Value": value}]
    kept_id = ebs.start_snapshot(
        VolumeSize=1, Description=legal_desc, Timeout=60, Tags=legal_tags)["SnapshotId"]
    ctx.on_cleanup(lambda: _retire(ebs, ec2, kept_id))
    assert kept_id.startswith("snap-"), f"snapshot id {kept_id!r}"
    want = {t["Key"]: t["Value"] for t in legal_tags}
    deadline = time.monotonic() + 60
    while True:
        snap = ec2.describe_snapshots(SnapshotIds=[kept_id])["Snapshots"][0]
        seen = {t["Key"]: t["Value"] for t in snap.get("Tags", [])}
        if seen == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == want, f"EC2 reports tags {seen!r}, expected {want!r}"

    reserved_desc = ctx.unique_name("sim2real-xsvc-awskey-")
    reserved_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": f"aws:{suffix}", "Value": value}]
    try:
        result = ebs.start_snapshot(
            VolumeSize=1, Description=reserved_desc, Timeout=60, Tags=reserved_tags)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda sid=result["SnapshotId"]: _retire(ebs, ec2, sid))
        raise AssertionError(f"StartSnapshot with an aws: tag key was accepted: {result.get('SnapshotId')!r}")
    assert got == ("ValidationException", f"Invalid tag key specified: aws:{suffix}"), f"StartSnapshot with an aws: key answered {got!r}"
    listed = []
    deadline = time.monotonic() + 60
    while listed != [kept_id] and time.monotonic() < deadline:
        listed = _owned_with_description(ec2, legal_desc)
        if listed != [kept_id]:
            time.sleep(2)
    assert listed == [kept_id], (
        f"the description filter lists {len(listed)} snapshot(s) for the plain-key snapshot, expected exactly it")
    stray = _owned_with_description(ec2, reserved_desc)
    assert stray == [], f"the refused request left snapshot(s): {stray!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
