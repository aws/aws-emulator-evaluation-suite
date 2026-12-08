"""export-only-three-part-path-on-mysql-snapshot-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-only-three-part-path-on-mysql-snapshot-rejected"
GROUP = "export"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "export-only-depth"}]
_TERMINAL = {"COMPLETE", "CANCELED", "FAILED"}


def _left(ctx, default: float = 1700.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an answer instead of a refusal raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the export started with status {answer.get('Status')!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s; raise with the last value at the deadline."""
    deadline = time.monotonic() + max(budget_s, 30.0)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _cluster_status(rds, ident: str) -> str:
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return "gone"
        raise


def _snapshot_status(rds, ident: str) -> str:
    try:
        return rds.describe_db_cluster_snapshots(
            DBClusterSnapshotIdentifier=ident)["DBClusterSnapshots"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return "gone"
        raise


def _tasks(rds, task_id: str) -> list:
    return rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"]


def _cancel_and_settle(ctx, rds, task_id: str) -> list:
    """Cancel the export unless it already ended, then wait for its terminal status."""
    tasks = _tasks(rds, task_id)
    if tasks and tasks[0]["Status"] not in _TERMINAL:
        rds.cancel_export_task(ExportTaskIdentifier=task_id)
    return _until(lambda: _tasks(rds, task_id), lambda t: not t or t[0]["Status"] in _TERMINAL,
                  min(900.0, _left(ctx) - 60), "export task terminal")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_cluster(ctx, rds, ident: str) -> None:
    rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    _until(lambda: _cluster_status(rds, ident), lambda s: s == "gone",
           min(900.0, _left(ctx) - 30), "cluster deleted")


def _drop_snapshot(ctx, rds, ident: str) -> None:
    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=ident)
    _until(lambda: _snapshot_status(rds, ident), lambda s: s == "gone",
           min(300.0, _left(ctx) - 30), "cluster snapshot deleted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartExportTask refuses, for an Aurora MySQL snapshot, an ExportOnly entry in the three-part
    database.schema.table form with InvalidParameterValue and starts no task, while the same request
    naming a database.table path starts an export.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_StartExportTask.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-export-snapshot.html
    """
    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_arn = kms.create_key(
        Description="sim2real export path depth",
        Tags=[{"TagKey": "sim2real", "TagValue": "export-only-depth"}])["KeyMetadata"]["Arn"]
    assert key_arn.startswith("arn:aws") and ":kms:" in key_arn, f"key ARN has shape {key_arn[:20]!r}"
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    bucket = ctx.unique_name("sim2real-expdepth-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-expdepth-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "export.rds.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="export-writes", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:PutObject*", "s3:GetObject*", "s3:ListBucket", "s3:DeleteObject*",
                        "s3:GetBucketLocation"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow", "Action": ["kms:CreateGrant", "kms:DescribeKey"],
             "Resource": key_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="export-writes"), "NoSuchEntity"))

    net = ctx.network()
    group = ctx.unique_name("sim2real-expdepth-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real export depth",
                               SubnetIds=list(net.subnet_ids), Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda g=group: rds.delete_db_subnet_group(DBSubnetGroupName=g),
                             "DBSubnetGroupNotFoundFault"))

    cluster = ctx.unique_name("sim2real-expdepth-")
    db_password = "Pw" + secrets.token_hex(12)
    rds.create_db_cluster(DBClusterIdentifier=cluster, Engine="aurora-mysql", DatabaseName="appdb",
                          MasterUsername="checkowner", MasterUserPassword=db_password,
                          DBSubnetGroupName=group, StorageEncrypted=True, DeletionProtection=False,
                          Tags=_TAGS)
    ctx.on_cleanup(_teardown(lambda c=cluster: _drop_cluster(ctx, rds, c), "DBClusterNotFoundFault"))
    _until(lambda: _cluster_status(rds, cluster), lambda s: s == "available",
           min(900.0, _left(ctx) - 600), "cluster available")

    snap = ctx.unique_name("sim2real-expdepth-")
    snap_arn = rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap, DBClusterIdentifier=cluster,
        Tags=_TAGS)["DBClusterSnapshot"]["DBClusterSnapshotArn"]
    ctx.on_cleanup(_teardown(lambda s=snap: _drop_snapshot(ctx, rds, s), "DBClusterSnapshotNotFoundFault"))
    assert snap_arn.startswith("arn:aws") and f":cluster-snapshot:{snap}" in snap_arn, (
        f"the snapshot ARN does not name the snapshot: shape {snap_arn.split(':')[2:3]!r}")
    _until(lambda: _snapshot_status(rds, snap), lambda s: s == "available",
           min(900.0, _left(ctx) - 400), "cluster snapshot available")

    def export(task_id: str, path: str):
        return rds.start_export_task(ExportTaskIdentifier=task_id, SourceArn=snap_arn,
                                     S3BucketName=bucket, IamRoleArn=role_arn, KmsKeyId=key_arn,
                                     ExportOnly=[path])

    deep_task = ctx.unique_name("sim2real-expdepth-deep-")
    ctx.on_cleanup(lambda t=deep_task: _cancel_and_settle(ctx, rds, t))
    deep_path = "appdb.sales.orders"
    got = _refusal(lambda: export(deep_task, deep_path))
    assert got == ("InvalidParameterValue", f"{deep_path} isn't a valid table path."), (
        f"a three-part path on a MySQL snapshot answered {got!r}")
    assert _tasks(rds, deep_task) == [], "the refused request left an export task behind"

    control_task = ctx.unique_name("sim2real-expdepth-ok-")
    ctx.on_cleanup(lambda t=control_task: _cancel_and_settle(ctx, rds, t))
    started = export(control_task, "appdb.orders")
    assert (started["ExportTaskIdentifier"], started["ExportOnly"]) == (control_task, ["appdb.orders"]), (
        f"the database.table export started with {started.get('ExportOnly')!r}")
    listed = _tasks(rds, control_task)
    assert [t["ExportOnly"] for t in listed] == [["appdb.orders"]], (
        f"DescribeExportTasks listed {[t.get('ExportOnly') for t in listed]!r} for the started export")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
