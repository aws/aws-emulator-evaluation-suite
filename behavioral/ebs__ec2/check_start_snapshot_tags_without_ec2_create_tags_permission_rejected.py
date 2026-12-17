"""start-snapshot-tags-without-ec2-create-tags-permission-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-snapshot-tags-without-ec2-create-tags-permission-rejected"
GROUP = "permissions"
SERVICES = ["ebs", "ec2"]

_SESSION = "sim2real-tagger"


def _trust(account: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })


def _grants(region: str, allow_tagging: bool) -> str:
    """EBS write access to snapshots in the Region; EC2 tagging of snapshots only when asked."""
    snapshots = f"arn:aws:ec2:{region}::snapshot/*"
    statements = [{
        "Effect": "Allow",
        "Action": ["ebs:StartSnapshot", "ebs:CompleteSnapshot"],
        "Resource": snapshots,
    }]
    if allow_tagging:
        statements.append({"Effect": "Allow", "Action": "ec2:CreateTags", "Resource": snapshots})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _gone_ok(undo, *codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise
    return run_undo


def _retire_snapshot(ebs, ec2, snapshot_id: str) -> None:
    """Seal the pending snapshot, wait until it settles, then delete it."""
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


def _assume(sts, role_arn: str) -> dict:
    """Session credentials for the role; its trust policy may take a few seconds to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {
                "aws_access_key_id": c["AccessKeyId"],
                "aws_secret_access_key": c["SecretAccessKey"],
                "aws_session_token": c["SessionToken"],
            }
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("assume_role never succeeded")


def _start_once_allowed(ctx, ebs_role, ebs_admin, ec2_admin, **kwargs) -> str:
    """StartSnapshot as the role, retrying only the refusals a new grant shows while it applies."""
    delay = 1.0
    for attempt in range(10):
        try:
            snapshot_id = ebs_role.start_snapshot(**kwargs)["SnapshotId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        ctx.on_cleanup(lambda sid=snapshot_id: _retire_snapshot(ebs_admin, ec2_admin, sid))
        return snapshot_id
    raise AssertionError("StartSnapshot was never allowed")


def _refusal(ctx, fn, ebs_admin, ec2_admin):
    """(code, message) of the refused call; a call that succeeds is cleaned up and fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    sid = result.get("SnapshotId")
    if sid:
        ctx.on_cleanup(lambda: _retire_snapshot(ebs_admin, ec2_admin, sid))
    raise AssertionError(f"expected StartSnapshot to be refused, but it returned {result!r}")


def _snapshots_described_as(ec2, description: str) -> list:
    found = []
    pages = ec2.get_paginator("describe_snapshots").paginate(
        OwnerIds=["self"], Filters=[{"Name": "description", "Values": [description]}]
    )
    for page in pages:
        found.extend(s["SnapshotId"] for s in page["Snapshots"])
    return found


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A StartSnapshot that carries Tags also needs ec2:CreateTags: without it the request is refused
    and no snapshot exists; once the role may tag snapshots, the same request succeeds and EC2
    reports the tags on the new snapshot.

    Reference: https://docs.aws.amazon.com/ebs/latest/userguide/ebsapi-permissions.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ebs = ctx.client("ebs")
    ec2 = ctx.client("ec2")

    role = ctx.unique_name("sim2real-xsvc-ebstag-")
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=_trust(ctx.account),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = created["Arn"]
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"role ARN {role_arn!r}"

    iam.put_role_policy(RoleName=role, PolicyName="snapshots", PolicyDocument=_grants(ctx.region, False))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="snapshots"), "NoSuchEntity"))

    creds = _assume(sts, role_arn)
    ebs_role = ctx.client("ebs", creds=creds)

    # Positive control: the role may start an untagged snapshot.
    control_desc = ctx.unique_name("sim2real-xsvc-untagged-")
    control_id = _start_once_allowed(
        ctx, ebs_role, ebs, ec2, VolumeSize=1, Description=control_desc, Timeout=60)
    assert control_id.startswith("snap-"), f"control snapshot id {control_id!r}"

    tag_key = "sim2real"
    tag_value = ctx.unique_name("v-")
    denied_desc = ctx.unique_name("sim2real-xsvc-tagged-")
    code, message = _refusal(ctx, lambda: ebs_role.start_snapshot(
        VolumeSize=1, Description=denied_desc, Timeout=60,
        Tags=[{"Key": tag_key, "Value": tag_value}],
    ), ebs, ec2)
    partition = role_arn.split(":")[1]
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    expected = (
        f"User: {caller} is not authorized to perform: ec2:CreateTags on resource: "
        f"arn:{partition}:ec2:{ctx.region}::snapshot/* because no identity-based policy allows "
        f"the ec2:CreateTags action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"tagged StartSnapshot without ec2:CreateTags answered {(code, message)!r}"
    )
    listed = []
    deadline = time.monotonic() + 60
    while listed != [control_id] and time.monotonic() < deadline:
        listed = _snapshots_described_as(ec2, control_desc)
        if listed != [control_id]:
            time.sleep(2)
    assert listed == [control_id], (
        f"the description filter lists {len(listed)} snapshot(s) for the untagged snapshot, expected exactly it")
    leaked = _snapshots_described_as(ec2, denied_desc)
    assert leaked == [], f"the refused StartSnapshot left snapshot(s) behind: {leaked!r}"

    # Restore: grant ec2:CreateTags on snapshots, and the identical tagged request goes through.
    iam.put_role_policy(RoleName=role, PolicyName="snapshots", PolicyDocument=_grants(ctx.region, True))
    tagged_id = _start_once_allowed(
        ctx, ebs_role, ebs, ec2, VolumeSize=1, Description=denied_desc, Timeout=60,
        Tags=[{"Key": tag_key, "Value": tag_value}],
    )
    assert tagged_id.startswith("snap-"), f"tagged snapshot id {tagged_id!r}"

    deadline = time.monotonic() + 60
    seen = None
    while True:
        snap = ec2.describe_snapshots(SnapshotIds=[tagged_id])["Snapshots"][0]
        seen = {t["Key"]: t["Value"] for t in snap.get("Tags", [])}
        if seen.get(tag_key) == tag_value or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {tag_key: tag_value}, f"EC2 reports tags {seen!r} on the tagged snapshot"
    assert snap["Description"] == denied_desc, f"EC2 reports description {snap['Description']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
