"""cli-rds-export-task-status-poll-until-complete."""
from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "cli-rds-export-task-status-poll-until-complete"
GROUP = "data-export"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Polling `aws rds describe-export-tasks` to COMPLETE matches the SDK-visible final object set."""
    from fidelity_tests_runner import require_tools

    require_tools("aws")

    s3 = ctx.client("s3")
    rds = ctx.client("rds")

    bucket = _create_bucket(ctx)
    role_arn = _create_export_role(ctx, bucket)
    kms_key_arn = _grant_kms(ctx, role_arn)
    sg_id = _create_db_security_group(ctx, 3306)
    db_name = "sim2real"
    instance = _create_mysql_instance(ctx, sg_id, db_name)
    _mysql_exec(
        ctx,
        instance["host"],
        instance["port"],
        "sim2real",
        instance["password"],
        db_name,
        ["CREATE TABLE only_table (id INT PRIMARY KEY, val VARCHAR(64))", "INSERT INTO only_table VALUES (1,'a'),(2,'b')"],
    )
    snapshot = _create_snapshot(ctx, instance["id"])

    task_id = ctx.unique_name("sim2real-cli-poll-export-")
    initial = _start_export_task_with_retry(ctx, rds, task_id, snapshot["arn"], bucket, role_arn, kms_key_arn)
    ctx.on_cleanup(lambda: _best_effort_cancel(rds, task_id))

    # the export is a genuine multi-minute state transition: the StartExportTask response itself
    # must not already be terminal, or the check could pass against a target that fakes synchronous export
    assert initial.get("Status") != "COMPLETE", f"export task {task_id} reported COMPLETE immediately after start"

    # the core of this check: drive the polling loop itself through the aws CLI, not the SDK
    deadline = time.monotonic() + _budget_s(ctx, 2700.0)
    status = None
    while time.monotonic() < deadline:
        cli_task = _run_aws(ctx, "rds", ["describe-export-tasks", "--export-task-identifier", task_id])["ExportTasks"][0]
        status = cli_task["Status"]
        if status in {"COMPLETE", "FAILED", "CANCELED"}:
            break
        time.sleep(1)
    if status not in {"COMPLETE", "FAILED", "CANCELED"} and _budget_spent(ctx):
        raise TimeoutError(f"export task {task_id} terminal: the run budget ended first; not graded")
    assert status == "COMPLETE", f"CLI polling never observed COMPLETE for {task_id}, last status={status}"

    # only one table was created, and only_table is its name: the export must have produced
    # exactly that table folder, not a guessed count
    prefix = f"{task_id}/{db_name}/"
    objects = s3.list_objects_v2(Bucket=bucket, Prefix=prefix)
    keys = [o["Key"] for o in objects.get("Contents", [])]
    assert keys, f"no objects found under {prefix}"
    table_folders = {k[len(prefix):].split("/", 1)[0] for k in keys}
    assert table_folders == {f"{db_name}.only_table"}, f"expected exactly the {db_name}.only_table folder, got {table_folders}"
    assert any(k.endswith(".parquet") for k in keys), f"no parquet files produced for the single table: {keys}"


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _retry_cleanup(fn, *retry_codes, gone_codes=(), timeout_s=900.0, interval_s=2.0):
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


def _start_export_task_with_retry(ctx, rds, task_id, source_arn, bucket, role_arn, kms_key_arn):
    # the role/KMS grant just created needs to propagate to RDS's own permission check; that is
    # genuine IAM eventual consistency, so retry the call itself instead of guessing a sleep
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    last_err = None
    while time.monotonic() < deadline:
        try:
            return rds.start_export_task(
                ExportTaskIdentifier=task_id,
                SourceArn=source_arn,
                S3BucketName=bucket,
                IamRoleArn=role_arn,
                KmsKeyId=kms_key_arn,
            )
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code not in {"InvalidParameterValue", "AccessDenied", "KMSKeyNotAccessibleFault"}:
                raise
            last_err = e
            time.sleep(2)
    if _budget_spent(ctx):
        raise TimeoutError(f"start_export_task for {task_id} accepted: the run budget ended first; not graded") from last_err
    raise AssertionError(f"start_export_task for {task_id} never succeeded within the IAM/KMS propagation window: {last_err}")


def _run_aws(ctx, service, args):
    aws_bin = shutil.which("aws")
    cmd = [aws_bin, service] + args + ["--region", ctx.region, "--output", "json"]
    result = subprocess.run(cmd, env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise AssertionError(f"aws {service} {args[0]} failed (rc={result.returncode}): {result.stderr}")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def _poll_until(probe, predicate, *, timeout_s=1200.0, interval_s=2.0, ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError("polled condition: the run budget ended first; not graded")
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _best_effort_cancel(rds, task_id):
    try:
        rds.cancel_export_task(ExportTaskIdentifier=task_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ExportTaskNotFound":
            return
        # a task that already reached a terminal state can no longer be canceled: nothing is left to stop
        if code == "InvalidExportTaskStateFault":
            tasks = rds.describe_export_tasks(ExportTaskIdentifier=task_id)["ExportTasks"]
            if not tasks or tasks[0]["Status"] in {"COMPLETE", "FAILED", "CANCELED"}:
                return
        raise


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
    # us-east-1 is the one region S3 CreateBucket rejects an explicit LocationConstraint for
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "rds-s3-behavioral"}]})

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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )["Role"]["Arn"]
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


def _grant_kms(ctx, role_arn):
    kms = ctx.client("kms")
    key = kms.create_key(
        Description="sim2real rds export behavioral test key",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": "rds-s3-behavioral"}],
    )["KeyMetadata"]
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


def _create_db_security_group(ctx, port):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC in this account/region for the native DB round-trip")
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
        timeout_s=_budget_s(ctx, 1200),
        interval_s=2,
        ctx=ctx,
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
        timeout_s=_budget_s(ctx, 1200),
        interval_s=2,
        ctx=ctx,
    )
    return {"id": snap_id, "arn": snap["DBSnapshotArn"]}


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2.0):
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
