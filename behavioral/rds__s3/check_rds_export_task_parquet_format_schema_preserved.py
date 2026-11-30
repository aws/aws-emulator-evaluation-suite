"""rds-export-task-parquet-format-schema-preserved."""
from __future__ import annotations

import secrets
import io
import json
import time
from typing import Any

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "rds-export-task-parquet-format-schema-preserved"
GROUP = "data-format"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:representation", "dp:api", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """StartExportTask writes Parquet objects to S3 that preserve the source
    table's column names and (loosely) its data types, verified by actually
    creating the table over the native MySQL wire protocol before snapshotting.
    """
    pymysql = _pymysql_or_skip()
    pq = _pyarrow_or_skip()

    bucket = _create_bucket(ctx)
    role_arn = _create_export_role(ctx, bucket, "export.rds.amazonaws.com")
    sg_id = _create_mysql_ingress_sg(ctx)
    db_id = _create_mysql_instance(ctx, sg_id=sg_id)
    inst = _wait_instance_available(ctx, db_id)
    endpoint = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]

    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))
    conn = pymysql.connect(
        host=endpoint_dial, port=port_dial, user="sim2root", password=_PASSWORD, connect_timeout=30
    )
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE DATABASE sim2real_export")
            cur.execute(
                "CREATE TABLE sim2real_export.widgets ("
                "id INT PRIMARY KEY, name VARCHAR(50), score DECIMAL(6,2), "
                "created_at DATETIME)"
            )
            cur.execute(
                "INSERT INTO sim2real_export.widgets VALUES "
                "(1, 'alpha', 12.50, '2024-01-01 00:00:00')"
            )
        conn.commit()
    finally:
        conn.close()

    snapshot_arn = _create_snapshot(ctx, db_id)
    kms_key_id = _create_export_kms_key(ctx)

    rds = ctx.client("rds")
    task_id = ctx.unique_name("sim2real-rds-export-")
    prefix = "schema-check"
    _start_export_task_with_retry(
        rds,
        ExportTaskIdentifier=task_id,
        SourceArn=snapshot_arn,
        S3BucketName=bucket,
        IamRoleArn=role_arn,
        KmsKeyId=kms_key_id,
        S3Prefix=prefix,
        ExportOnly=["sim2real_export.widgets"],
    )
    ctx.on_cleanup(lambda: _cancel_export_task(rds, task_id))
    task = _wait_export_task(ctx, task_id)
    assert task["Status"] == "COMPLETE", f"export task ended in {task['Status']!r}"

    keys = _list_export_objects(ctx, bucket, f"{prefix}/{task_id}/")
    table_keys = [k for k in keys if "widgets" in k and k.endswith(".parquet")]
    assert table_keys, f"no parquet objects found for widgets table under {keys!r}"

    s3 = ctx.client("s3")
    body = s3.get_object(Bucket=bucket, Key=table_keys[0])["Body"].read()
    schema = pq.read_table(io.BytesIO(body)).schema
    names = set(schema.names)
    assert names == {"id", "name", "score", "created_at"}, f"unexpected columns: {names}"
    id_type = str(schema.field("id").type).lower()
    assert "int" in id_type, f"id column exported as {id_type!r}, expected an integer type"
    name_type = str(schema.field("name").type).lower()
    assert name_type in ("string", "large_string"), f"name column exported as {name_type!r}, expected string"
    score_type = str(schema.field("score").type).lower()
    assert "decimal" in score_type, f"score column exported as {score_type!r}, lost its decimal precision"
    created_at_type = str(schema.field("created_at").type).lower()
    assert "timestamp" in created_at_type, f"created_at column exported as {created_at_type!r}, expected a timestamp type"


_PASSWORD = "S2r" + secrets.token_urlsafe(18)


def _pymysql_or_skip():
    import pymysql

    return pymysql


def _pyarrow_or_skip():
    import pyarrow.parquet as pq

    return pq


def _poll_until(probe, predicate, timeout_s=1800.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rds-s3-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, name) -> None:
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


def _create_export_role(ctx, bucket_name: str, trust_service: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rds-export-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": trust_service}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:PutObject*",
                    "s3:GetObject*",
                    "s3:ListBucket",
                    "s3:DeleteObject*",
                    "s3:GetBucketLocation",
                ],
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
            }
        ],
    }
    pol_name = ctx.unique_name("sim2real-rds-export-policy-")
    iam.put_role_policy(RoleName=name, PolicyName=pol_name, PolicyDocument=json.dumps(policy_doc))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName=pol_name))
    return role["Arn"]


def _delete_sg_retrying(ec2, sg_id: str) -> None:
    """Delete a security group, retrying while it is still attached to a deleting instance.

    ``delete_db_instance`` returns long before the instance's ENI actually detaches, so an
    immediate ``delete_security_group`` routinely fails with ``DependencyViolation``.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 900.0
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
            time.sleep(5.0)


def _delete_subnet_group_retrying(rds, name: str) -> None:
    """Delete a DB subnet group, retrying while a deleting instance still holds it."""
    deadline = time.monotonic() + 900.0
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() >= deadline:
                raise
            time.sleep(2.0)


def _create_mysql_ingress_sg(ctx) -> str:
    """A security group in the shared network admitting only the in-VPC runner on 3306."""
    ec2 = ctx.client("ec2")
    vpc_id = ctx.network().vpc_id
    name = ctx.unique_name("sim2real-rds-mysql-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real behavioral mysql ingress", VpcId=vpc_id
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_retrying(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(3306)],
    )
    return sg_id


def _create_mysql_instance(ctx, sg_id: str) -> str:
    """A private mysql instance in the shared network's private subnets."""
    rds = ctx.client("rds")
    subnet_group = ctx.unique_name("sim2real-rds-src-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="sim2real rds-s3 export source",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: _delete_subnet_group_retrying(rds, subnet_group))
    db_id = ctx.unique_name("sim2real-rds-src-")
    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        Engine="mysql",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="sim2root",
        MasterUserPassword=_PASSWORD,
        StorageEncrypted=True,
        BackupRetentionPeriod=1,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(DBInstanceIdentifier=db_id, SkipFinalSnapshot=True))
    return db_id


def _wait_instance_available(ctx, db_id: str) -> dict[str, Any]:
    rds = ctx.client("rds")

    def probe():
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]

    return _poll_until(probe, lambda i: i["DBInstanceStatus"] == "available", timeout_s=1800.0, interval_s=20.0)


def _create_snapshot(ctx, db_id: str) -> str:
    rds = ctx.client("rds")
    snap_id = ctx.unique_name("sim2real-rds-snap-")
    rds.create_db_snapshot(DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=db_id)
    ctx.on_cleanup(lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id))

    def probe():
        return rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]

    snap = _poll_until(probe, lambda s: s["Status"] == "available", timeout_s=1800.0, interval_s=20.0)
    return snap["DBSnapshotArn"]


def _create_export_kms_key(ctx) -> str:
    """RDS export rejects an AWS managed key (e.g. ``alias/aws/rds``) with
    InvalidParameterValue: "only customer managed keys are allowed" — confirmed against real
    AWS. A KMS key can never be deleted immediately (7-day minimum pending window), so this
    schedules deletion on cleanup rather than removing it outright.
    """
    kms = ctx.client("kms")
    key_id = kms.create_key(
        Description="sim2real rds-s3 export encryption key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[
            {"TagKey": "sim2real:managed", "TagValue": "true"},
            {"TagKey": "sim2real:prefix", "TagValue": "sim2real-behav"},
        ],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    return key_id


def _start_export_task_with_retry(rds, **kwargs) -> None:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 90.0
    while True:
        try:
            rds.start_export_task(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "IamRoleNotFound" or time.monotonic() > deadline:
                raise
            time.sleep(2.0)


# The suite's cleanup budget.
_CLEANUP_S = 1800.0
_EXPORT_ENDED = {"COMPLETE", "FAILED", "CANCELED", "CANCELING"}


def _cancel_export_task(rds, task_id):
    """Cancel the export unless it has already ended; while it is in a state that refuses the
    cancel, retry every 2 s to the cleanup deadline."""
    deadline = time.monotonic() + _CLEANUP_S
    while True:
        try:
            rds.cancel_export_task(ExportTaskIdentifier=task_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ExportTaskNotFound":
                return
            if code != "InvalidExportTaskStateFault":
                raise
        tasks = rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"]
        if not tasks or tasks[0]["Status"] in _EXPORT_ENDED:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"export task {task_id} still {tasks[0]['Status']} at the cleanup deadline")
        time.sleep(2)


def _wait_export_task(ctx, task_id: str, timeout_s: float = 2400.0) -> dict[str, Any]:
    rds = ctx.client("rds")
    terminal = {"COMPLETE", "FAILED", "CANCELED"}

    def probe():
        return rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"][0]

    return _poll_until(probe, lambda t: t["Status"] in terminal, timeout_s=timeout_s, interval_s=20.0)


def _list_export_objects(ctx, bucket: str, prefix: str) -> list[str]:
    s3 = ctx.client("s3")
    keys: list[str] = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            keys.append(obj["Key"])
    return keys


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
