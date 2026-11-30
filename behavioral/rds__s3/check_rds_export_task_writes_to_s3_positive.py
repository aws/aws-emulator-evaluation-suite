"""rds-export-task-writes-to-s3-positive."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
import uuid

import botocore.exceptions

from behavioral_harness import tags

CHECK = "rds-export-task-writes-to-s3-positive"
GROUP = "snapshot-export"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """StartExportTask with a valid IAM role, KMS key and bucket, exporting a snapshot that holds
    table rows, writes non-empty Parquet data objects to the bucket once the task is COMPLETE."""
    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    ec2 = ctx.client("ec2")

    bucket = _create_bucket(ctx, s3)
    key_arn = _create_kms_key(ctx, kms)
    role_arn = _create_export_role(ctx, iam, bucket, key_arn)
    sg_id = _create_db_ingress(ctx, ec2, port=3306)
    snapshot_arn = _create_snapshot(ctx, rds, sg_id)

    export_task_id = ctx.unique_name("sim2real-rds-export-")
    _start_export_task_with_retry(
        rds,
        ExportTaskIdentifier=export_task_id,
        SourceArn=snapshot_arn,
        S3BucketName=bucket,
        IamRoleArn=role_arn,
        KmsKeyId=key_arn,
    )
    ctx.on_cleanup(lambda: _cancel_export_task_quietly(rds, export_task_id))

    task = _wait_export_task_terminal(rds, export_task_id)
    assert task["Status"] == "COMPLETE", (
        f"export task ended in {task['Status']!r}: {task.get('FailureCause')}"
    )

    objects = _list_objects(s3, bucket, prefix=f"{export_task_id}/")
    assert len(objects) > 0, (
        "export task reported COMPLETE but no objects were written to S3"
    )
    parquet_objects = [o for o in objects if o["Key"].endswith(".parquet")]
    assert parquet_objects, (
        f"no .parquet data objects found under {export_task_id}/: {[o['Key'] for o in objects][:10]}"
    )
    assert all(o["Size"] > 0 for o in parquet_objects), (
        f"exported .parquet object(s) are zero bytes: {[o['Key'] for o in parquet_objects if o['Size'] == 0]}"
    )




def _create_bucket(ctx, s3):
    bucket = ctx.unique_name("sim2real-rds-export-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    return bucket


def _empty_and_delete_bucket(s3, bucket):
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        contents = page.get("Contents", [])
        if contents:
            failed = s3.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in contents]}
            ).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    s3.delete_bucket(Bucket=bucket)


def _create_kms_key(ctx, kms):
    key = kms.create_key(
        Description="sim2real RDS snapshot export test key",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    key_id = key["KeyMetadata"]["KeyId"]
    key_arn = key["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    )
    return key_arn


def _create_export_role(ctx, iam, bucket, key_arn, *, s3_actions=None, extra_kms=True):
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "export.rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_name = ctx.unique_name("sim2real-rds-exp-role-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    statements = [
        {
            "Sid": "S3Access",
            "Effect": "Allow",
            "Action": s3_actions
            if s3_actions is not None
            else [
                "s3:PutObject*",
                "s3:ListBucket",
                "s3:GetObject*",
                "s3:DeleteObject*",
                "s3:GetBucketLocation",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }
    ]
    if extra_kms:
        statements.append(
            {
                "Sid": "KmsAccess",
                "Effect": "Allow",
                "Action": ["kms:CreateGrant", "kms:DescribeKey"],
                "Resource": key_arn,
            }
        )
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
    )
    return role_arn


def _create_db_ingress(ctx, ec2, *, port):
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])[
        "Vpcs"
    ]
    if not vpcs:
        raise AssertionError(
            "no shared network VPC in this account/region to place the private DB for the "
            "native MySQL round-trip that seeds real table data"
        )
    vpc_id = vpcs[0]["VpcId"]
    name = ctx.unique_name("sim2real-rds-export-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real RDS export test - temporary DB ingress",
        VpcId=vpc_id,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }
        ],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id))
    return sg_id


def _seed_table_data(ctx, *, host, port, user, password, db):
    host, port = ctx.endpoint_host(host, port)
    # A snapshot with no user rows exports only a manifest and no .parquet data.
    statements = [
        "CREATE TABLE t1 (id INT PRIMARY KEY, val VARCHAR(64))",
        "INSERT INTO t1 (id, val) VALUES (1,'a'),(2,'b'),(3,'c'),(4,'d'),(5,'e')",
    ]
    try:
        import pymysql  # type: ignore
    except ImportError:
        pymysql = None
    if pymysql is not None:
        conn = pymysql.connect(
            host=host,
            port=port,
            user=user,
            password=password,
            database=db,
            connect_timeout=30,
        )
        try:
            with conn.cursor() as cur:
                for stmt in statements:
                    cur.execute(stmt)
            conn.commit()
        finally:
            conn.close()
        return
    import shutil
    import subprocess

    mysql_bin = shutil.which("mysql")
    if mysql_bin is None:
        raise AssertionError(
            "neither the pymysql driver nor the mysql CLI is available to seed real table data"
        )
    subprocess.run(
        [mysql_bin, "-h", host, "-P", str(port), "-u", user, f"-p{password}", db],
        input=";\n".join(statements) + ";\n",
        text=True,
        check=True,
        env=ctx.subprocess_env(),
        timeout=60,
    )


def _create_snapshot(ctx, rds, sg_id):
    instance_id = ctx.unique_name("sim2real-rds-exp-")
    db_name = "sim2real"
    password = "Sim2Real-" + uuid.uuid4().hex[:12]
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        MasterUsername="simadmin",
        MasterUserPassword=password,
        DBName=db_name,
        AllocatedStorage=20,
        BackupRetentionPeriod=0,
        StorageType="gp2",
        PubliclyAccessible=False,
        MultiAZ=False,
        VpcSecurityGroupIds=[sg_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True
        )
    )
    instance = _wait_db_instance_available(rds, instance_id)
    _seed_table_data(
        ctx,
        host=instance["Endpoint"]["Address"],
        port=instance["Endpoint"]["Port"],
        user="simadmin",
        password=password,
        db=db_name,
    )

    snapshot_id = ctx.unique_name("sim2real-rds-exp-snap-")
    rds.create_db_snapshot(
        DBSnapshotIdentifier=snapshot_id,
        DBInstanceIdentifier=instance_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snapshot_id))
    snapshot = _wait_snapshot_available(rds, snapshot_id)
    return snapshot["DBSnapshotArn"]


def _wait_db_instance_available(rds, instance_id, timeout_s=2400.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        resp = rds.describe_db_instances(DBInstanceIdentifier=instance_id)
        status = resp["DBInstances"][0]["DBInstanceStatus"]
        if status == "available":
            return resp["DBInstances"][0]
        if status in ("failed", "incompatible-parameters", "incompatible-network"):
            raise AssertionError(
                f"DB instance {instance_id} entered terminal status {status}"
            )
        time.sleep(interval_s)
    raise AssertionError(
        f"DB instance {instance_id} did not become available within {timeout_s}s (last={status})"
    )


def _wait_snapshot_available(rds, snapshot_id, timeout_s=1800.0, interval_s=15.0):
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        resp = rds.describe_db_snapshots(DBSnapshotIdentifier=snapshot_id)
        snap = resp["DBSnapshots"][0]
        status = snap["Status"]
        if status == "available":
            return snap
        if status == "failed":
            raise AssertionError(f"snapshot {snapshot_id} failed")
        time.sleep(interval_s)
    raise AssertionError(
        f"snapshot {snapshot_id} did not become available within {timeout_s}s (last={status})"
    )


def _wait_export_task_terminal(rds, export_task_id, timeout_s=3600.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    task = None
    while time.monotonic() < deadline:
        resp = rds.describe_export_tasks(ExportTaskIdentifier=export_task_id)
        tasks = resp["ExportTasks"]
        if tasks:
            task = tasks[0]
            if task["Status"] in ("COMPLETE", "FAILED", "CANCELED"):
                return task
        time.sleep(interval_s)
    raise AssertionError(
        f"export task {export_task_id} did not reach a terminal state within {timeout_s}s "
        f"(last={task})"
    )


def _start_export_task_with_retry(rds, *, timeout_s=150.0, interval_s=15.0, **kwargs):
    # A freshly created IAM role/KMS grant can take a short time to propagate; see
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return rds.start_export_task(**kwargs)
        except botocore.exceptions.ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in (
                "IamRoleMissingPermissions",
                "InvalidS3BucketFault",
                "KMSKeyNotAccessibleFault",
            ):
                last_exc = exc
                time.sleep(interval_s)
                continue
            raise
    raise last_exc


# The suite's cleanup budget.
_CLEANUP_S = 1800.0
_EXPORT_ENDED = {"COMPLETE", "FAILED", "CANCELED", "CANCELING"}


def _cancel_export_task_quietly(rds, export_task_id):
    """Cancel the export unless it has already ended; while it is in a state that refuses the
    cancel, retry every 2 s to the cleanup deadline."""
    deadline = time.monotonic() + _CLEANUP_S
    while True:
        try:
            rds.cancel_export_task(ExportTaskIdentifier=export_task_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ExportTaskNotFound":
                return
            if code != "InvalidExportTaskStateFault":
                raise
        tasks = rds.describe_export_tasks(ExportTaskIdentifier=export_task_id)["ExportTasks"]
        if not tasks or tasks[0]["Status"] in _EXPORT_ENDED:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"export task {export_task_id} still {tasks[0]['Status']} at the cleanup deadline")
        time.sleep(2)


def _list_objects(s3, bucket, prefix):
    objects = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        objects.extend(
            {"Key": o["Key"], "Size": o["Size"]} for o in page.get("Contents", [])
        )
    return objects


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
