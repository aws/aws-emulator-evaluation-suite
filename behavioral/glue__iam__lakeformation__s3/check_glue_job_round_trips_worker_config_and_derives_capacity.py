"""glue-job-round-trips-worker-config-and-derives-capacity."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "glue-job-round-trips-worker-config-and-derives-capacity"
GROUP = "glue-job-config"
SERVICES = ["glue", "iam", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Glue job (glueetl, Glue 4.0, 2 x G.1X) reads back with every declared value, the
    MaxCapacity/AllocatedCapacity Glue derives from the workers, and defaults for omitted fields.
    """
    bucket = _bucket(ctx)
    role = _role(ctx, trust_service="glue.amazonaws.com",
                 managed=("service-role/AWSGlueServiceRole", "AmazonS3FullAccess"))
    db = _sql_name(ctx, "sim2real_gluelf_")
    job = _etl_job(ctx, role, bucket, db, "usage_events")

    j = ctx.client("glue").get_job(JobName=job)["Job"]
    assert j["Name"] == job and j["Role"] == role, f"job {j.get('Name')!r} role {j.get('Role')!r}"
    assert j["Command"] == {"Name": "glueetl", "PythonVersion": "3",
                            "ScriptLocation": f"s3://{bucket}/scripts/etl.py"}, (
        f"Command {j.get('Command')!r}")
    assert (j["GlueVersion"], j["WorkerType"], j["NumberOfWorkers"]) == ("4.0", "G.1X", 2), (
        f"worker config {(j.get('GlueVersion'), j.get('WorkerType'), j.get('NumberOfWorkers'))!r}")
    assert (j["Timeout"], j["MaxRetries"]) == (10, 0), (
        f"Timeout/MaxRetries {(j.get('Timeout'), j.get('MaxRetries'))!r}, declared (10, 0)")
    assert j["DefaultArguments"] == {"--database": db, "--table": "usage_events",
                                     "--out_bucket": bucket, "--out_key": "out/count.txt"}, (
        f"DefaultArguments {j.get('DefaultArguments')!r}")
    # Derived: one DPU per G.1X worker.
    assert j.get("MaxCapacity") == 2.0, f"MaxCapacity {j.get('MaxCapacity')!r}, 2 x G.1X is 2.0"
    assert j.get("AllocatedCapacity") == 2, f"AllocatedCapacity {j.get('AllocatedCapacity')!r}"
    # Defaults for omitted fields.
    assert j.get("ExecutionProperty") == {"MaxConcurrentRuns": 1}, (
        f"ExecutionProperty default {j.get('ExecutionProperty')!r}")
    assert j.get("JobMode") == "SCRIPT", f"JobMode default {j.get('JobMode')!r}"
    # Omissions stay omissions.
    for key in ("Connections", "SecurityConfiguration", "NotificationProperty"):
        assert key not in j, f"{key} was never declared, GetJob returned {key}={j.get(key)!r}"


#: IAM principal propagation into Lake Formation and STS is eventual; every retry below is bounded
#: and keyed to the one refusal that propagation produces.
_PROPAGATION_DEADLINE_S = 120.0


def _code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (a negative's shape)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error code")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code — for asserting either side of a transition."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _sql_name(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-gluelf-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Teardown: an already-deleted bucket is fine; any other failure raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _database(ctx, *, governed: bool) -> str:
    """governed=True sets an EMPTY CreateTableDefaultPermissions, so tables here get no
    IAM_ALLOWED_PRINCIPALS grant and Lake Formation enforces its own permissions on them. The
    account-wide DataLakeSettings are left alone: a concurrent check would inherit a change."""
    glue = ctx.client("glue")
    name = _sql_name(ctx, "sim2real_gluelf_")
    db_input = {"Name": name}
    if governed:
        db_input["CreateTableDefaultPermissions"] = []
    glue.create_database(DatabaseInput=db_input, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_database(Name=name)))
    return name


#: A parquet table partitioned by service and date, for checks that exercise only the catalog;
#: a check whose job reads rows uses _csv_table.
_PARQUET_COLUMNS = [
    {"Name": "accountarn", "Type": "string"}, {"Name": "accountid", "Type": "string"},
    {"Name": "accountname", "Type": "string"}, {"Name": "eventname", "Type": "string"},
    {"Name": "eventtype", "Type": "string"}, {"Name": "timestamp", "Type": "bigint"},
    {"Name": "consoleregion", "Type": "string"},
]
_PARTITION_KEYS = [{"Name": "serviceid", "Type": "string"}, {"Name": "eventdate", "Type": "date"}]


def _parquet_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "parquet", "compressionType": "snappy",
                       "typeOfData": "file"},
        "PartitionKeys": _PARTITION_KEYS,
        "StorageDescriptor": {
            "Columns": _PARQUET_COLUMNS, "Location": location,
            "InputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe",
                "Parameters": {"serialization.format": "1"}},
            "Compressed": True}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _csv_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "accountid", "Type": "string"},
                        {"Name": "eventname", "Type": "string"},
                        {"Name": "timestamp", "Type": "bigint"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _quiet(fn) -> None:
    """Teardown: already gone is fine (a table the database delete cascaded to); any other
    failure raises."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - re-raised unless the resource is already gone
        if "NotFound" not in type(exc).__name__ and "not found" not in str(exc).lower():
            raise


def _role(ctx, *, trust_service: str | None, managed: tuple = (), inline: list | None = None) -> str:
    """A role trusted by `trust_service`, or by this account when None (so the check can assume it).
    One cleanup undoes everything attached to it, registered before the first attach."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluelf-")
    principal = ({"Service": trust_service} if trust_service
                 else {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal,
                                                "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return arn


def _delete_role(ctx, name: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    try:
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _grant(ctx, principal: str, resource: dict, permissions: list) -> None:
    """Lake Formation resolves a fresh role against IAM with a lag ('Invalid principal'); retry
    that refusal only, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    lf = ctx.client("lakeformation")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                 Resource=resource, Permissions=permissions)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException"
                    and "Invalid principal" in err.get("Message", "")) \
                    or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: lf.revoke_permissions(
        Principal={"DataLakePrincipalIdentifier": principal}, Resource=resource,
        Permissions=permissions)))


def _assume(ctx, role_arn: str) -> dict:
    """Credentials for role_arn. A fresh role's trust policy is not assumable at once; retry the
    AccessDenied that produces, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            cr = sts.assume_role(RoleArn=role_arn,
                                 RoleSessionName=ctx.unique_name("s2r-"))["Credentials"]
            return {"aws_access_key_id": cr["AccessKeyId"],
                    "aws_secret_access_key": cr["SecretAccessKey"],
                    "aws_session_token": cr["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _settled(fn, *, until: str, timeout_s: float = 60.0) -> str:
    """Poll fn()'s outcome ("OK" or an error code) until it equals `until`; return the last seen.
    Absorbs a fresh session's IAM propagation; an outcome that never equals `until` is returned
    for the caller's assertion to fail on."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = _outcome(fn)
        if last == until:
            return last
        time.sleep(3)
    return last


#: A Glue 4.0 Spark run on 2 x G.1X takes about 40-60 s to a terminal state; the deadline allows
#: for a cold account's tail.
_JOB_RUN_DEADLINE_S = 900.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")

#: The ETL script; its last line writes the row count it read to S3, so the job's result is
#: observable outside its logs.
_ETL_SCRIPT = (
    "import sys\n"
    "import boto3\n"
    "from awsglue.utils import getResolvedOptions\n"
    "from awsglue.context import GlueContext\n"
    "from pyspark.context import SparkContext\n"
    'args = getResolvedOptions(sys.argv, ["database", "table", "out_bucket", "out_key"])\n'
    "glueContext = GlueContext(SparkContext())\n"
    'dyf = glueContext.create_dynamic_frame.from_catalog(database=args["database"], '
    'table_name=args["table"])\n'
    "n = dyf.count()\n"
    "print(n)\n"
    'boto3.client("s3").put_object(Bucket=args["out_bucket"], Key=args["out_key"], '
    "Body=str(n).encode())\n"
)

#: Three rows, so a count of 3 can only come from reading the object.
_SEED_CSV = b"a-001,login,1700000000\na-002,logout,1700000060\na-003,login,1700000120\n"


def _etl_job(ctx, role_arn: str, bucket: str, db: str, table: str) -> str:
    glue = ctx.client("glue")
    ctx.client("s3").put_object(Bucket=bucket, Key="scripts/etl.py", Body=_ETL_SCRIPT.encode())
    name = ctx.unique_name("sim2real-gluelf-")
    glue.create_job(
        Name=name, Role=role_arn,
        Command={"Name": "glueetl", "PythonVersion": "3",
                 "ScriptLocation": f"s3://{bucket}/scripts/etl.py"},
        GlueVersion="4.0", WorkerType="G.1X", NumberOfWorkers=2, Timeout=10, MaxRetries=0,
        DefaultArguments={"--database": db, "--table": table, "--out_bucket": bucket,
                          "--out_key": "out/count.txt"},
        Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_job(JobName=name)))
    return name


def _run(ctx, job: str, arguments: dict | None = None) -> dict:
    """Start one run and poll it to a terminal state, retrying only the two refusals propagation
    causes, inside one bounded deadline."""
    from botocore.exceptions import ClientError

    glue = ctx.client("glue")
    kwargs = {"JobName": job}
    if arguments:
        kwargs["Arguments"] = arguments
    deadline = time.monotonic() + _JOB_RUN_DEADLINE_S
    while True:
        try:
            run_id = glue.start_job_run(**kwargs)["JobRunId"]
        except ClientError as exc:
            # A run that just finished keeps its concurrency slot for about 30 s.
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" \
                    or time.monotonic() > deadline:
                raise
            time.sleep(5)
            continue
        ctx.on_cleanup(lambda r=run_id: _delete_run_logs(ctx, r))
        final = _poll(lambda r=run_id: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
                      lambda r: r["JobRunState"] in _TERMINAL,
                      timeout_s=max(deadline - time.monotonic(), 60.0), interval_s=5.0,
                      description=f"run {run_id} of {job} reached a terminal state")
        # A role created seconds ago is not yet assumable by Glue and the first run ends FAILED;
        # that looks like every fault under test, so the run is discarded and re-run.
        if final["JobRunState"] == "FAILED" and _ROLE_NOT_READY in (final.get("ErrorMessage") or "") \
                and time.monotonic() < deadline:
            continue
        return final


#: The run-level refusal a not-yet-assumable role produces (see _run). Matched only to RETRY.
_ROLE_NOT_READY = "should be given assume role permissions"


def _delete_run_logs(ctx, run_id: str) -> None:
    """Glue writes each run's streams, named after the run id, into account-shared /aws-glue/*
    groups. Delete this run's streams only; the shared groups are not this check's to delete."""
    from botocore.exceptions import ClientError

    logs = ctx.client("logs")
    try:
        for group in logs.describe_log_groups(logGroupNamePrefix="/aws-glue/")["logGroups"]:
            gname = group["logGroupName"]
            for page in logs.get_paginator("describe_log_streams").paginate(
                    logGroupName=gname, logStreamNamePrefix=run_id):
                for stream in page.get("logStreams") or []:
                    logs.delete_log_stream(logGroupName=gname,
                                           logStreamName=stream["logStreamName"])
    except ClientError as exc:
        # A stream another run's teardown already removed is not a leak; anything else raises.
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _read_count(ctx, bucket: str) -> str:
    return ctx.client("s3").get_object(Bucket=bucket, Key="out/count.txt")["Body"].read().decode()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
