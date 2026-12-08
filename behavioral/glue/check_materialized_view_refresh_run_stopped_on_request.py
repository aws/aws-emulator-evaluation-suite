"""materialized-view-refresh-run-stopped-on-request."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "materialized-view-refresh-run-stopped-on-request"
GROUP = "materialized-views"
SERVICES = ["glue"]

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_VIEW = "order_totals"
_BASE = "orders"
_NOT_RUNNING = "No task found in Running state for input database and table name combination"

# Builds an Iceberg base table and an aggregate materialized view over it, then adds a row the
# view does not yet reflect.
_BUILD = """\
import sys
from awsglue.context import GlueContext
from awsglue.utils import getResolvedOptions
from pyspark.context import SparkContext

opts = getResolvedOptions(sys.argv, ["target_db"])
db = opts["target_db"]
spark = GlueContext(SparkContext()).spark_session
spark.sql(f"CREATE TABLE glue_catalog.{db}.orders (id INT, customer STRING, amount BIGINT) USING iceberg")
spark.sql(f"INSERT INTO glue_catalog.{db}.orders VALUES (1, 'ana', 10), (2, 'ben', 20), (3, 'ana', 5)")
spark.sql(
    f"CREATE MATERIALIZED VIEW glue_catalog.{db}.order_totals AS "
    f"SELECT customer, COUNT(*) AS n, SUM(amount) AS total FROM glue_catalog.{db}.orders GROUP BY customer"
)
spark.sql(f"INSERT INTO glue_catalog.{db}.orders VALUES (4, 'ben', 7)")
"""


def _undo(fn, *absent: str):
    """A cleanup for ``fn`` that treats only ``absent`` codes as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


def _purge(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done`` holds; raise naming the last state seen once ``budget_s`` runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            state = value if isinstance(value, str) else value.get("JobRunState", value.get("Status"))
            raise AssertionError(f"{what} still {state!r} after {budget_s:.0f} s")
        time.sleep(2 if budget_s < 120 else 5)


def _settle_job_run(glue, job: str, run_id: str, budget_s: float) -> None:
    """Stop the build run if it still runs and wait for a terminal state."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state in ("STARTING", "RUNNING", "WAITING"):
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _poll(
        lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
        lambda s: s in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"),
        budget_s,
        "the build job run",
    )


def _settle_refresh(glue, catalog: str, db: str, view: str, run_id: str, budget_s: float) -> None:
    """Stop the refresh run if it is still active and wait until it is terminal."""

    def status() -> str:
        return glue.get_materialized_view_refresh_task_run(
            CatalogId=catalog, MaterializedViewRefreshTaskRunId=run_id
        )["MaterializedViewRefreshTaskRun"]["Status"]

    if status() in ("STARTING", "RUNNING"):
        try:
            glue.stop_materialized_view_refresh_task_run(
                CatalogId=catalog, DatabaseName=db, TableName=view
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "MaterializedViewRefreshTaskNotRunningException":
                raise
    _poll(status, lambda s: s in ("SUCCEEDED", "FAILED", "STOPPED"), budget_s, "the refresh run")


def _role_policy(account: str, region: str, bucket: str, db: str, role_arn: str) -> str:
    glue_arn = f"arn:aws:glue:{region}:{account}"
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": [
                        "glue:GetCatalog", "glue:GetCatalogs", "glue:GetDatabase",
                        "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
                        "glue:CreateTable", "glue:UpdateTable", "glue:DeleteTable",
                    ],
                    "Resource": [
                        f"{glue_arn}:catalog",
                        f"{glue_arn}:database/{db}",
                        f"{glue_arn}:table/{db}/*",
                    ],
                },
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                    "Resource": f"arn:aws:s3:::{bucket}/*",
                },
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
                {
                    "Effect": "Allow",
                    "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"arn:aws:logs:{region}:{account}:log-group:/aws-glue/*",
                },
                {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
                {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn},
            ],
        }
    )


def _iceberg_conf(account: str, region: str, warehouse: str) -> str:
    pairs = [
        ("spark.sql.extensions", "org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions"),
        ("spark.sql.catalog.glue_catalog", "org.apache.iceberg.spark.SparkCatalog"),
        ("spark.sql.catalog.glue_catalog.type", "glue"),
        ("spark.sql.catalog.glue_catalog.warehouse", warehouse),
        ("spark.sql.catalog.glue_catalog.glue.region", region),
        ("spark.sql.catalog.glue_catalog.glue.id", account),
        ("spark.sql.catalog.glue_catalog.glue.account-id", account),
        ("spark.sql.defaultCatalog", "glue_catalog"),
    ]
    first, *rest = (f"{k}={v}" for k, v in pairs)
    return " ".join([first] + [f"--conf {p}" for p in rest])


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A stop sent right after a materialized view's refresh task run starts either ends that run
    STOPPED or, once the run has already SUCCEEDED, is refused as not running; a further stop, with no
    run in progress, is refused with MaterializedViewRefreshTaskNotRunningException.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    account = ctx.account
    region = ctx.region

    bucket = ctx.unique_name("sim2real-glue-mvstop-")[:63].lower()
    where = {} if region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_undo(lambda: _purge(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="scripts/build.py", Body=_BUILD.encode())

    role = ctx.unique_name("sim2real-glue-mvstop-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                               "Action": "sts:AssumeRole"}],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    # Spark identifiers in a materialized view allow only letters, digits and underscores.
    db = ctx.unique_name("sim2real_glue_mvstop_").replace("-", "_").lower()
    iam.put_role_policy(
        RoleName=role, PolicyName="mv-build",
        PolicyDocument=_role_policy(account, region, bucket, db, role_arn),
    )
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=role, PolicyName="mv-build"), "NoSuchEntity"))

    glue.create_database(
        DatabaseInput={"Name": db, "Description": "sim2real", "LocationUri": f"s3://{bucket}/warehouse/{db}"}
    )
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    ctx.on_cleanup(_undo(lambda: glue.delete_table(DatabaseName=db, Name=_BASE), "EntityNotFoundException"))
    ctx.on_cleanup(_undo(lambda: glue.delete_table(DatabaseName=db, Name=_VIEW), "EntityNotFoundException"))

    job = ctx.unique_name("sim2real-glue-mvstop-build-")
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/scripts/build.py", "PythonVersion": "3"},
        GlueVersion="5.1",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        Timeout=20,
        MaxRetries=0,
        DefaultArguments={
            "--datalake-formats": "iceberg",
            "--enable-glue-datacatalog": "true",
            "--conf": _iceberg_conf(account, region, f"s3://{bucket}/warehouse"),
            "--target_db": db,
        },
        Description="sim2real",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_undo(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    # IAM propagation: a role created moments ago fails the run before Spark starts, so start
    # again, backing off, while the run reports the role as not yet assumable.
    for attempt in range(6):
        try:
            build_id = glue.start_job_run(JobName=job)["JobRunId"]
        except ClientError as exc:
            # A just-failed run can still hold the job's single run slot for a moment.
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" or attempt == 5:
                raise
            time.sleep(min(2 ** (attempt + 2), 30))
            continue
        ctx.on_cleanup(
            _undo(lambda rid=build_id: _settle_job_run(glue, job, rid, max(60.0, ctx.time_left() - 60)),
                  "EntityNotFoundException")
        )
        build = _poll(
            lambda rid=build_id: glue.get_job_run(JobName=job, RunId=rid)["JobRun"],
            lambda r: r["JobRunState"] in ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"),
            max(120.0, ctx.time_left() - 600),
            "the build job run",
        )
        if "assume role permissions" not in build.get("ErrorMessage", "") or attempt == 5:
            break
        time.sleep(min(2 ** (attempt + 2), 30))
    assert build["JobRunState"] == "SUCCEEDED", (
        f"the build job ended {build['JobRunState']!r}: {build.get('ErrorMessage', '')[:300]!r}"
    )


    view = glue.get_table(CatalogId=account, DatabaseName=db, Name=_VIEW)["Table"]
    assert view.get("IsMaterializedView") is True, f"IsMaterializedView is {view.get('IsMaterializedView')!r}"

    started = glue.start_materialized_view_refresh_task_run(
        CatalogId=account, DatabaseName=db, TableName=_VIEW
    )
    run_id = started.get("MaterializedViewRefreshTaskRunId", "")
    assert _UUID.match(run_id), f"refresh run id has an unexpected shape (len={len(run_id)})"
    ctx.on_cleanup(
        _undo(lambda: _settle_refresh(glue, account, db, _VIEW, run_id, max(60.0, ctx.time_left() - 60)),
              "EntityNotFoundException")
    )

    # An accepted stop ends the run STOPPED; a run that already finished refuses the stop instead.
    try:
        stopped = glue.stop_materialized_view_refresh_task_run(
            CatalogId=account, DatabaseName=db, TableName=_VIEW
        )
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert code == "MaterializedViewRefreshTaskNotRunningException", f"the stop gave {code!r}: {msg!r}"
        assert msg == _NOT_RUNNING, f"the stop said {msg!r}"
        expected = "SUCCEEDED"
    else:
        assert set(stopped) <= {"ResponseMetadata"}, (
            f"StopMaterializedViewRefreshTaskRun returned {sorted(stopped)!r}"
        )
        expected = "STOPPED"

    final = _poll(
        lambda: glue.get_materialized_view_refresh_task_run(
            CatalogId=account, MaterializedViewRefreshTaskRunId=run_id
        )["MaterializedViewRefreshTaskRun"],
        lambda r: r["Status"] in ("SUCCEEDED", "FAILED", "STOPPED"),
        max(120.0, ctx.time_left() - 240),
        "the refresh run",
    )
    assert final["Status"] == expected, f"the refresh run ended {final['Status']!r}, not {expected!r}"
    assert (final.get("DatabaseName"), final.get("TableName")) == (db, _VIEW), "the run names another view"

    try:
        again = glue.stop_materialized_view_refresh_task_run(
            CatalogId=account, DatabaseName=db, TableName=_VIEW
        )
    except ClientError as exc:
        code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"a second stop with no run in progress succeeded: {again!r}")
    assert code == "MaterializedViewRefreshTaskNotRunningException", f"a second stop gave {code!r}: {msg!r}"
    assert msg == _NOT_RUNNING, f"a second stop said {msg!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
