"""rds-export-task-respects-s3-prefix-positive."""
from __future__ import annotations

import json
import time
import uuid

import botocore.exceptions

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "rds-export-task-respects-s3-prefix-positive"
GROUP = "data-format"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """StartExportTask's S3Prefix is honored as the leading path segment of every exported object key."""
    rds = ctx.client("rds")
    s3 = ctx.client("s3")

    bucket = _create_bucket(ctx)
    role_arn = _create_export_role(ctx, bucket)
    kms_key_arn = _create_export_kms_key(ctx, role_arn)
    sg_id = _create_db_security_group(ctx, 3306)
    db_name = "sim2real"
    instance = _create_mysql_instance(ctx, sg_id, db_name=db_name)
    _mysql_exec(
        ctx,
        instance["host"],
        instance["port"],
        "sim2real",
        instance["password"],
        db_name,
        [
            "CREATE TABLE t1 (id INT PRIMARY KEY, val VARCHAR(64))",
            "INSERT INTO t1 (id, val) VALUES (1,'a'),(2,'b'),(3,'c')",
        ],
    )
    snapshot = _create_snapshot(ctx, instance["id"])

    task_id = ctx.unique_name("sim2real-export-")
    s3_prefix = "custom/nested/export-prefix"
    _start_export_task_with_retry(
        rds,
        ExportTaskIdentifier=task_id,
        SourceArn=snapshot["arn"],
        S3BucketName=bucket,
        IamRoleArn=role_arn,
        KmsKeyId=kms_key_arn,
        S3Prefix=s3_prefix,
    )
    ctx.on_cleanup(lambda: _best_effort_cancel(rds, task_id))
    task = _wait_export_task(rds, task_id)
    assert task["Status"] == "COMPLETE", f"export task ended in {task['Status']}: {task.get('FailureCause')}"
    assert task["S3Prefix"] == s3_prefix

    # every object the task wrote is a descendant of s3_prefix/task_id/, and the table name is
    # present in the per-table sub-path, per the documented base-prefix convention:
    # https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ExportSnapshot.FileNames.html
    expected_root = f"{s3_prefix}/{task_id}/"
    objects = s3.list_objects_v2(Bucket=bucket, Prefix=expected_root)
    keys = [o["Key"] for o in objects.get("Contents", [])]
    assert keys, f"no objects were written under {expected_root} in bucket {bucket}"
    assert all(k.startswith(expected_root) for k in keys), f"objects escaped the requested S3Prefix: {keys}"
    assert any("t1" in k for k in keys), f"no object key referenced the exported table t1: {keys}"

    # nothing at all should have been written outside the requested prefix
    prefix_root = s3_prefix.split("/", 1)[0] + "/"
    root_objects = s3.list_objects_v2(Bucket=bucket)
    all_keys = [o["Key"] for o in root_objects.get("Contents", [])]
    assert all(k.startswith(prefix_root) for k in all_keys), f"objects written outside the requested prefix: {all_keys}"


def _retry_cleanup(fn, *retry_codes, gone_codes=(), timeout_s=900.0, interval_s=20.0):
    """A teardown call, retried while AWS answers a dependency code; an already-gone resource is done."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return None
            if code not in retry_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _poll_until(probe, predicate, *, timeout_s=1200.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


# The suite's cleanup budget.
_CLEANUP_S = 1800.0
_EXPORT_ENDED = {"COMPLETE", "FAILED", "CANCELED", "CANCELING"}


def _best_effort_cancel(rds, task_id):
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


def _empty_bucket(s3, name):
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            failed = s3.delete_objects(Bucket=name, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rds-export-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _cleanup():
        _empty_bucket(s3, name)
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _create_export_role(ctx, bucket_name):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-rds-export-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "export.rds.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    statement = {
        "Sid": "ExportPolicy",
        "Effect": "Allow",
        "Action": ["s3:PutObject*", "s3:ListBucket", "s3:GetObject*", "s3:DeleteObject*", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
    }
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return role_arn


def _create_export_kms_key(ctx, role_arn):
    kms = ctx.client("kms")
    key = kms.create_key(Description="sim2real rds export behavioral test key", KeyUsage="ENCRYPT_DECRYPT")["KeyMetadata"]
    key_id = key["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))
    iam = ctx.client("iam")
    role_name = role_arn.rsplit("/", 1)[-1]
    policy_name = f"{role_name}-kms"
    statement = {
        "Sid": "AllowExportKms",
        "Effect": "Allow",
        "Action": ["kms:CreateGrant", "kms:DescribeKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"],
        "Resource": key["Arn"],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return key["Arn"]


def _start_export_task_with_retry(rds, *, timeout_s=150.0, interval_s=15.0, **kwargs):
    # A freshly created IAM role/KMS grant can take a short time to propagate; retry the actual
    # call on the transient codes RDS uses for that instead of sleeping unconditionally beforehand.
    # https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_general.html#troubleshoot_general_eventual-consistency
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            rds.start_export_task(**kwargs)
            return
        except botocore.exceptions.ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("IamRoleMissingPermissions", "IamRoleNotFound", "KMSKeyNotAccessibleFault"):
                last_exc = exc
                time.sleep(interval_s)
                continue
            raise
    raise last_exc


def _create_db_security_group(ctx, port):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC in this account/region to place the private DB for the native DB round-trip")
    vpc_id = vpcs[0]["VpcId"]
    name = ctx.unique_name("sim2real-rds-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds behavioral test - temporary DB ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)]
    )
    ctx.on_cleanup(lambda: _retry_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id), "DependencyViolation"))
    return sg_id


def _create_mysql_instance(ctx, sg_id, db_name):
    rds = ctx.client("rds")
    instance_id = ctx.unique_name("sim2real-rds-mysql-")
    password = f"Sim2Real{uuid.uuid4().hex[:12]}!"
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        Engine="mysql",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword=password,
        DBName=db_name,
        VpcSecurityGroupIds=[sg_id],
        PubliclyAccessible=False,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True))
    inst = _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available",
        timeout_s=1200,
        interval_s=20,
    )
    return {
        "id": instance_id,
        "arn": inst["DBInstanceArn"],
        "password": password,
        "host": inst["Endpoint"]["Address"],
        "port": inst["Endpoint"]["Port"],
    }


def _create_snapshot(ctx, instance_id):
    rds = ctx.client("rds")
    snap_id = ctx.unique_name("sim2real-rds-snap-")
    rds.create_db_snapshot(DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=instance_id)
    ctx.on_cleanup(lambda: rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id))
    snap = _poll_until(
        lambda: rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0],
        lambda s: s["Status"] == "available",
        timeout_s=1200,
        interval_s=20,
    )
    return {"id": snap_id, "arn": snap["DBSnapshotArn"]}


def _wait_export_task(rds, task_id, timeout_s=2700.0, interval_s=30.0):
    terminal = {"COMPLETE", "FAILED", "CANCELED"}
    return _poll_until(
        lambda: rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"][0],
        lambda t: t["Status"] in terminal,
        timeout_s=timeout_s,
        interval_s=interval_s,
    )


def _mysql_exec(ctx, host, port, user, password, db, statements):
    try:
        import pymysql  # type: ignore
    except ImportError:
        pymysql = None
    host_dial, port_dial = ctx.endpoint_host(host, int(port))
    if pymysql is not None:
        conn = pymysql.connect(host=host_dial, port=port_dial, user=user, password=password, database=db, connect_timeout=30)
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
        raise RequiredToolMissing(['pymysql', 'mysql'])
    sql = ";\n".join(statements) + ";\n"
    subprocess.run(
        [mysql_bin, "-h", host_dial, "-P", str(port_dial), "-u", user, f"-p{password}", db],
        input=sql,
        text=True,
        check=True,
        env=ctx.subprocess_env(),
        timeout=60,
    )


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
