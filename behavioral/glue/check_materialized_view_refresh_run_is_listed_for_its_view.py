"""materialized-view-refresh-run-is-listed-for-its-view."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "materialized-view-refresh-run-is-listed-for-its-view"
GROUP = "materialized-views"
SERVICES = ["glue"]

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_JOB_RUN_RE = re.compile(r"^jr_[0-9a-f]+$")
_WAIT_BUDGET_S = 1500.0
_JOB_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR", "EXPIRED")
_REFRESH_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")
_JOB_LOG_GROUPS = ("/aws-glue/jobs/output", "/aws-glue/jobs/error", "/aws-glue/jobs/logs-v2")

_SCRIPT = """import sys
from awsglue.context import GlueContext
from awsglue.utils import getResolvedOptions
from pyspark.context import SparkContext

args = getResolvedOptions(sys.argv, ["database"])
spark = GlueContext(SparkContext()).spark_session
db = args["database"]
spark.sql(f"CREATE TABLE glue_catalog.{db}.readings (id int, category string) USING iceberg")
spark.sql(f"INSERT INTO glue_catalog.{db}.readings VALUES (1, 'north'), (2, 'north'), (3, 'south')")
spark.sql(
    f"CREATE MATERIALIZED VIEW glue_catalog.{db}.readings_by_category AS "
    f"SELECT category, COUNT(*) AS readings FROM glue_catalog.{db}.readings GROUP BY category"
)
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, probe, done, what: str, *, floor_s: float = 60.0, interval_s: float = 2.0):
    """Poll ``probe()`` until ``done(value)``, within the check's remaining budget; raise otherwise."""
    left = ctx.time_left()
    budget = max(floor_s, min(_WAIT_BUDGET_S, (left - 120.0) if left is not None else _WAIT_BUDGET_S))
    deadline = time.monotonic() + budget
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {last!r}")
        time.sleep(interval_s)
        interval_s = min(interval_s * 1.5, 15.0)


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-mvrefresh-").lower()
    if ctx.region == "us-east-1":  # us-east-1 takes no LocationConstraint
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _definer_role(ctx, bucket: str) -> str:
    """A role Glue assumes both for the job that defines the view and for the view's refreshes."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mvrefresh-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    inline = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="view-data", PolicyDocument=json.dumps(inline))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="view-data"), "NoSuchEntity"))
    return arn


def _start_job_run(glue, job: str, database: str) -> str:
    """Start the job; a freshly created role can take a few seconds to become usable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return glue.start_job_run(JobName=job, Arguments={"--database": database})["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _settle_job_run(ctx, glue, job: str, run_id: str) -> None:
    """Leave the job run terminal before what it uses goes away."""
    state = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"]
    if state not in _JOB_TERMINAL:
        glue.batch_stop_job_run(JobName=job, JobRunIds=[run_id])
    _wait_for(
        ctx,
        lambda: glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]["JobRunState"],
        lambda s: s in _JOB_TERMINAL,
        "the job run reaching a terminal state",
        floor_s=240.0,
    )


def _settle_refresh(ctx, glue, database: str, view: str, run_id: str) -> None:
    """Leave the refresh run terminal before the view and its role go away."""
    status = glue.get_materialized_view_refresh_task_run(
        CatalogId=ctx.account, MaterializedViewRefreshTaskRunId=run_id
    )["MaterializedViewRefreshTaskRun"]["Status"]
    if status not in _REFRESH_TERMINAL:
        glue.stop_materialized_view_refresh_task_run(CatalogId=ctx.account, DatabaseName=database, TableName=view)
    _wait_for(
        ctx,
        lambda: glue.get_materialized_view_refresh_task_run(
            CatalogId=ctx.account, MaterializedViewRefreshTaskRunId=run_id
        )["MaterializedViewRefreshTaskRun"]["Status"],
        lambda s: s in _REFRESH_TERMINAL,
        "the refresh run reaching a terminal state",
        floor_s=240.0,
    )


def _delete_run_log_streams(logs, run_id: str) -> None:
    """Remove the streams one job run wrote into the shared Glue job log groups."""
    for group in _JOB_LOG_GROUPS:
        try:
            pages = logs.get_paginator("describe_log_streams").paginate(
                logGroupName=group, logStreamNamePrefix=run_id
            )
            names = [s["logStreamName"] for page in pages for s in page["logStreams"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        for stream in names:
            _teardown(
                lambda s=stream, g=group: logs.delete_log_stream(logGroupName=g, logStreamName=s),
                "ResourceNotFoundException",
            )()


def _listed_runs(glue, catalog: str, database: str, view: str) -> list:
    runs = []
    kwargs = {"CatalogId": catalog, "DatabaseName": database, "TableName": view}
    while True:
        page = glue.list_materialized_view_refresh_task_runs(**kwargs)
        runs.extend(page["MaterializedViewRefreshTaskRuns"])
        if not page.get("NextToken"):
            return runs
        kwargs["NextToken"] = page["NextToken"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:representation",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An on-demand refresh of a materialized view succeeds and is listed under that view with its id,
    database, table, definer role and terminal status, while the base table lists no refresh run.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    bucket = _bucket(ctx)
    role_arn = _definer_role(ctx, bucket)

    database = ctx.unique_name("sim2real_mvrefresh_db_").replace("-", "_")
    glue.create_database(
        DatabaseInput={"Name": database, "LocationUri": f"s3://{bucket}/warehouse/{database}.db/"}
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    base, view = "readings", "readings_by_category"
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=base), "EntityNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=view), "EntityNotFoundException"))

    s3.put_object(Bucket=bucket, Key="scripts/define_view.py", Body=_SCRIPT.encode())
    job = ctx.unique_name("sim2real-mvrefresh-job-")
    conf = " --conf ".join(
        [
            "spark.sql.extensions=org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions",
            "spark.sql.catalog.glue_catalog=org.apache.iceberg.spark.SparkCatalog",
            "spark.sql.catalog.glue_catalog.type=glue",
            f"spark.sql.catalog.glue_catalog.warehouse=s3://{bucket}/warehouse",
            f"spark.sql.catalog.glue_catalog.glue.region={ctx.region}",
            f"spark.sql.catalog.glue_catalog.glue.id={ctx.account}",
            f"spark.sql.catalog.glue_catalog.glue.account-id={ctx.account}",
            "spark.sql.defaultCatalog=glue_catalog",
        ]
    )
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/scripts/define_view.py", "PythonVersion": "3"},
        DefaultArguments={"--enable-glue-datacatalog": "true", "--conf": conf},
        GlueVersion="5.1",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        Timeout=15,
        MaxRetries=0,
        ExecutionProperty={"MaxConcurrentRuns": 3},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    defined = None
    for attempt in range(3):
        job_run = _start_job_run(glue, job, database)
        ctx.on_cleanup(lambda r=job_run: _delete_run_log_streams(logs, r))
        ctx.on_cleanup(lambda r=job_run: _settle_job_run(ctx, glue, job, r))
        assert _JOB_RUN_RE.match(job_run), f"JobRunId {job_run!r} lacks the jr_ shape"
        defined = _wait_for(
            ctx,
            lambda r=job_run: glue.get_job_run(JobName=job, RunId=r)["JobRun"],
            lambda r: r["JobRunState"] in _JOB_TERMINAL,
            "the defining job run finishing",
        )
        # A role created moments ago can fail the run before Glue may assume it; that alone is retried.
        if "should be given assume role permissions" not in (defined.get("ErrorMessage") or "") or attempt == 2:
            break
        time.sleep(2)  # IAM propagation exposes no condition to poll
    assert defined["JobRunState"] == "SUCCEEDED", (
        f"job defining the view ended {defined['JobRunState']!r}: {defined.get('ErrorMessage')!r}"
    )
    view_table = glue.get_table(DatabaseName=database, Name=view)["Table"]
    assert view_table.get("IsMaterializedView") is True, (
        f"the view reads IsMaterializedView={view_table.get('IsMaterializedView')!r}"
    )

    refresh_id = glue.start_materialized_view_refresh_task_run(
        CatalogId=ctx.account, DatabaseName=database, TableName=view, FullRefresh=True
    )["MaterializedViewRefreshTaskRunId"]
    ctx.on_cleanup(lambda: _settle_refresh(ctx, glue, database, view, refresh_id))
    assert _UUID_RE.match(refresh_id), f"refresh run id {refresh_id!r} is not a UUID"

    finished = _wait_for(
        ctx,
        lambda: glue.get_materialized_view_refresh_task_run(
            CatalogId=ctx.account, MaterializedViewRefreshTaskRunId=refresh_id
        )["MaterializedViewRefreshTaskRun"],
        lambda r: r["Status"] in _REFRESH_TERMINAL,
        "the refresh run finishing",
    )
    assert finished["Status"] == "SUCCEEDED", (
        f"refresh ended {finished['Status']!r}: {finished.get('ErrorMessage')!r}"
    )

    listed = [r for r in _listed_runs(glue, ctx.account, database, view) if r["MaterializedViewRefreshTaskRunId"] == refresh_id]
    assert len(listed) == 1, f"the view's refresh listing holds {len(listed)} entries for the started run"
    entry = listed[0]
    got = {k: entry.get(k) for k in ("DatabaseName", "TableName", "CatalogId", "Role", "Status")}
    want = {"DatabaseName": database, "TableName": view, "CatalogId": ctx.account, "Role": role_arn, "Status": "SUCCEEDED"}
    assert got == want, (
        f"listed refresh run differs in {sorted(k for k in want if got[k] != want[k])!r}; "
        f"status {got['Status']!r}, table {got['TableName']!r}"
    )
    assert entry.get("RefreshType") == "FULL", f"a FullRefresh request lists RefreshType {entry.get('RefreshType')!r}"
    assert entry.get("CustomerId") == ctx.account, "the listed run names an account other than the caller's"
    assert entry["CreationTime"] <= entry["EndTime"], (
        f"listed run ends {entry['EndTime']!r} before it was created {entry['CreationTime']!r}"
    )

    base_runs = _listed_runs(glue, ctx.account, database, base)
    assert base_runs == [], (
        f"the base table, never refreshed, lists {len(base_runs)} refresh run(s) with statuses "
        f"{[r.get('Status') for r in base_runs]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
