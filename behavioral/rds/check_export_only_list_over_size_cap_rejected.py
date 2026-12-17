"""export-only-list-over-size-cap-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-only-list-over-size-cap-rejected"
GROUP = "export"
SERVICES = ["rds"]

_DONE = {"COMPLETE", "CANCELED", "FAILED"}


def _room(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the check's time left (minus a teardown reserve) is shorter."""
    left = ctx.time_left()
    return cap_s if left is None else min(cap_s, max(60.0, left - 300.0))


def _undo(fn, *gone_codes: str):
    """A teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a started export raises instead."""
    try:
        started = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the export started with status {started.get('Status')!r}")


def _wait_for(read, ok, what: str, budget_s: float):
    """Read until ``ok(value)``, backing off from 2 s to 15 s; raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _cluster_state(rds, name: str) -> str:
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return "gone"
        raise


def _snapshot_state(rds, name: str) -> str:
    try:
        snaps = rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=name)["DBClusterSnapshots"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return "gone"
        raise
    return snaps[0]["Status"]


def _tasks_named(rds, task: str) -> list:
    return rds.describe_export_tasks(ExportTaskIdentifier=task)["ExportTasks"]


def _stop_task(ctx, rds, task: str) -> None:
    """Cancel ``task`` if it runs, then wait until it reports a terminal status."""
    listed = _tasks_named(rds, task)
    if not listed:
        return
    if listed[0]["Status"] not in _DONE:
        try:
            rds.cancel_export_task(ExportTaskIdentifier=task)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ExportTaskNotFound", "InvalidExportTaskStateFault"):
                raise
    _wait_for(lambda: _tasks_named(rds, task)[0]["Status"], lambda s: s in _DONE,
              f"export {task} terminal", _room(ctx, 900.0))


def _drop_cluster(ctx, rds, name: str) -> None:
    rds.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True)
    _wait_for(lambda: _cluster_state(rds, name), lambda s: s == "gone",
              f"cluster {name} deleted", _room(ctx, 900.0))


def _drop_snapshot(ctx, rds, name: str) -> None:
    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=name)
    _wait_for(lambda: _snapshot_state(rds, name), lambda s: s == "gone",
              f"snapshot {name} deleted", _room(ctx, 600.0))


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartExportTask refuses an ExportOnly list larger than its documented 200 KB maximum and
    starts no task, while the same request with a one-entry list starts the export.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-export-snapshot.Considerations.html
    """
    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-exsize-")
    tag_set = [{"Key": "sim2real", "Value": base}]

    key_arn = kms.create_key(Description=f"{base} export key",
                             Tags=[{"TagKey": "sim2real", "TagValue": base}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_undo(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
                         "NotFoundException"))

    bucket = base.lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda b=bucket: _empty_bucket_then_delete(s3, b), "NoSuchBucket"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "export.rds.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=tag_set)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda r=base: iam.delete_role(RoleName=r), "NoSuchEntity"))
    writes = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:PutObject*", "s3:GetObject*", "s3:ListBucket", "s3:DeleteObject*",
                    "s3:GetBucketLocation"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["kms:CreateGrant", "kms:DescribeKey"], "Resource": key_arn}]}
    iam.put_role_policy(RoleName=base, PolicyName="snapshot-export", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_undo(lambda r=base: iam.delete_role_policy(RoleName=r, PolicyName="snapshot-export"),
                         "NoSuchEntity"))

    rds.create_db_subnet_group(DBSubnetGroupName=base, DBSubnetGroupDescription="export size cap",
                               SubnetIds=list(ctx.network().subnet_ids), Tags=tag_set)
    ctx.on_cleanup(_undo(lambda g=base: rds.delete_db_subnet_group(DBSubnetGroupName=g),
                         "DBSubnetGroupNotFoundFault"))

    rds.create_db_cluster(DBClusterIdentifier=base, Engine="aurora-postgresql", DatabaseName="sales",
                          MasterUsername="exportowner", MasterUserPassword="Pw" + secrets.token_hex(12),
                          DBSubnetGroupName=base, StorageEncrypted=True, DeletionProtection=False,
                          Tags=tag_set)
    ctx.on_cleanup(_undo(lambda c=base: _drop_cluster(ctx, rds, c), "DBClusterNotFoundFault"),
                   holds_earlier=True)
    _wait_for(lambda: _cluster_state(rds, base), lambda s: s == "available", "cluster available",
              _room(ctx, 1200.0))

    snap_arn = rds.create_db_cluster_snapshot(DBClusterSnapshotIdentifier=base, DBClusterIdentifier=base,
                                              Tags=tag_set)["DBClusterSnapshot"]["DBClusterSnapshotArn"]
    ctx.on_cleanup(_undo(lambda s=base: _drop_snapshot(ctx, rds, s), "DBClusterSnapshotNotFoundFault"))
    _wait_for(lambda: _snapshot_state(rds, base), lambda s: s == "available", "snapshot available",
              _room(ctx, 900.0))

    def start(task: str, only: list):
        return lambda: rds.start_export_task(ExportTaskIdentifier=task, SourceArn=snap_arn,
                                             S3BucketName=bucket, IamRoleArn=role_arn,
                                             KmsKeyId=key_arn, ExportOnly=only)

    # 17000 entries of 13 characters ("sales.s" and six digits) hold 221000 bytes, over 200 KB.
    oversize = [f"sales.s{i:06d}" for i in range(17000)]
    refused = f"{base}-big"
    ctx.on_cleanup(lambda t=refused: _stop_task(ctx, rds, t))
    got = _refusal(start(refused, oversize))
    assert got == ("InvalidParameterValue",
                   "The ExportOnly list exceeds the maximum allowed size of 200 KB."), (
        f"an ExportOnly list of 221000 bytes answered {got!r}")
    leftover = _tasks_named(rds, refused)
    assert leftover == [], f"the refused request left {len(leftover)} export task(s) behind"

    control = f"{base}-one"
    ctx.on_cleanup(lambda t=control: _stop_task(ctx, rds, t))
    started = start(control, ["sales"])()
    assert (started["ExportTaskIdentifier"], started["ExportOnly"]) == (control, ["sales"]), (
        f"the one-entry export started as {started.get('ExportTaskIdentifier')!r} "
        f"with {started.get('ExportOnly')!r}")
    listed = _tasks_named(rds, control)
    assert [(t["SourceArn"] == snap_arn, t["ExportOnly"]) for t in listed] == [(True, ["sales"])], (
        f"DescribeExportTasks listed {[t.get('ExportOnly') for t in listed]!r} for the started export")

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
