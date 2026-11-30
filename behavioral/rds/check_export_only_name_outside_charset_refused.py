"""export-only-name-outside-charset-refused."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-only-name-outside-charset-refused"
GROUP = "export"
SERVICES = ["rds"]

_TAG = [{"Key": "sim2real", "Value": "export-only-charset"}]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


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


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected StartExportTask to be refused, but it was accepted: {result!r}")


def _poll(read, done, budget_s, what):
    """Read until ``done(value)``, backing off from 2 s; raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _cluster_status(rds, cluster_id):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return "gone"
        raise


def _cluster_snapshot_status(rds, snap_id):
    try:
        snaps = rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterSnapshotNotFoundFault":
            return "gone"
        raise
    return snaps["DBClusterSnapshots"][0]["Status"]


def _export_tasks(rds, task_id):
    return rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"]


def _drop_cluster(rds, cluster_id, budget_s):
    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    _poll(lambda: _cluster_status(rds, cluster_id), lambda s: s == "gone", budget_s, "cluster deleted")


def _drop_cluster_snapshot(rds, snap_id, budget_s):
    rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=snap_id)
    _poll(lambda: _cluster_snapshot_status(rds, snap_id), lambda s: s == "gone", budget_s,
          "cluster snapshot deleted")


def _settle_export(rds, task_id, budget_s):
    """Cancel the export if it still runs, then wait until it reports a terminal status."""
    terminal = {"COMPLETE", "CANCELED", "FAILED"}
    tasks = _export_tasks(rds, task_id)
    if tasks and tasks[0]["Status"] not in terminal:
        rds.cancel_export_task(ExportTaskIdentifier=task_id)
    _poll(lambda: _export_tasks(rds, task_id), lambda t: not t or t[0]["Status"] in terminal,
          budget_s, "export task terminal")


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})


def _drop_bucket(s3, bucket):
    _empty_bucket(s3, bucket)
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartExportTask refuses an ExportOnly database name holding a hyphen with InvalidParameterValue
    and starts no task, while the same request naming an underscore database starts an export.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ExportSnapshot.html
    """
    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    key_id = kms.create_key(
        Description="sim2real export-only charset key",
        Tags=[{"TagKey": "sim2real", "TagValue": "export-only-charset"}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    bucket = ctx.unique_name("sim2real-exponly-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _drop_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    role = ctx.unique_name("sim2real-exponly-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "export.rds.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    policy = "export-writes"
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r, policy), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:PutObject*", "s3:GetObject*", "s3:ListBucket", "s3:DeleteObject*",
                            "s3:GetBucketLocation"],
                 "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
                {"Effect": "Allow", "Action": ["kms:CreateGrant", "kms:DescribeKey"],
                 "Resource": "*"},
            ],
        }),
    )

    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-exponly-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real export-only charset",
        SubnetIds=list(net.subnet_ids), Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(
        lambda g=subnet_group: rds.delete_db_subnet_group(DBSubnetGroupName=g),
        "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-exponly-db-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine="aurora-mysql", DatabaseName="sim2real_db",
        MasterUsername="sim2realadmin", MasterUserPassword="Xp7" + secrets.token_hex(12),
        DBSubnetGroupName=subnet_group, StorageEncrypted=True, DeletionProtection=False,
        Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(
        lambda c=cluster_id: _drop_cluster(rds, c, min(900.0, ctx.time_left())),
        "DBClusterNotFoundFault"))
    _poll(lambda: _cluster_status(rds, cluster_id), lambda s: s == "available",
          min(1200.0, _wait_budget(ctx, 600)), "cluster available")

    snap_id = ctx.unique_name("sim2real-exponly-snap-")
    snap_arn = rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=snap_id, DBClusterIdentifier=cluster_id, Tags=_TAG,
    )["DBClusterSnapshot"]["DBClusterSnapshotArn"]
    ctx.on_cleanup(_teardown(
        lambda s=snap_id: _drop_cluster_snapshot(rds, s, min(600.0, ctx.time_left())),
        "DBClusterSnapshotNotFoundFault"))
    _poll(lambda: _cluster_snapshot_status(rds, snap_id), lambda s: s == "available",
          min(900.0, _wait_budget(ctx, 600)), "cluster snapshot available")

    def start(task_id, only):
        return lambda: rds.start_export_task(
            ExportTaskIdentifier=task_id, SourceArn=snap_arn, S3BucketName=bucket,
            IamRoleArn=role_arn, KmsKeyId=key_id, ExportOnly=only,
        )

    refused_task = ctx.unique_name("sim2real-exponly-bad-")
    code, message = _refusal(start(refused_task, ["sim2real-db"]))
    assert code == "InvalidParameterValue", (
        f"a hyphenated ExportOnly name was refused with {code!r}, expected 'InvalidParameterValue'"
    )
    expected = (
        "sim2real-db isn't a valid valid table name for the export table task. Table names can "
        "contain only basic Latin letters, digits 0-9, dollar symbols ($), and underscores (_)."
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    leaked = _export_tasks(rds, refused_task)
    assert leaked == [], f"the refused request still created an export task: {leaked!r}"

    accepted_task = ctx.unique_name("sim2real-exponly-ok-")
    started = start(accepted_task, ["sim2real_db"])()
    ctx.on_cleanup(lambda t=accepted_task: _settle_export(rds, t, min(900.0, ctx.time_left())))
    assert started["ExportOnly"] == ["sim2real_db"], (
        f"the accepted export echoed ExportOnly {started.get('ExportOnly')!r}"
    )

    pages = rds.get_paginator("describe_export_tasks").paginate(SourceArn=snap_arn)
    by_source = {t["ExportTaskIdentifier"]: t for page in pages for t in page["ExportTasks"]}
    assert set(by_source) == {accepted_task}, (
        f"exports of the snapshot were {sorted(by_source)!r}, expected only the accepted one"
    )
    task = by_source[accepted_task]
    assert task["ExportOnly"] == ["sim2real_db"], f"stored ExportOnly was {task.get('ExportOnly')!r}"
    assert task["SourceType"] == "SNAPSHOT", f"stored SourceType was {task.get('SourceType')!r}"
    assert task["S3Bucket"] == bucket, f"stored S3Bucket was {task.get('S3Bucket')!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
