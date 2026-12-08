"""materialized-view-full-refresh-task-run-succeeds."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "materialized-view-full-refresh-task-run-succeeds"
GROUP = "materialized-views"
SERVICES = ["glue", "s3", "iam"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_RUN_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR"}
_REFRESH_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED"}
# A Spark job run plus a managed refresh run; each wait is capped here and by the time left.
_WAIT_BUDGET_S = 1200.0

# In "build" mode, creates an Iceberg base table and an aggregate materialized view over it, then
# adds a row the view does not hold yet so the refresh has work. In "read" mode, writes the view's
# stored rows as JSON to the given key of the warehouse bucket.
_SCRIPT = """import json
import sys

import boto3
from awsglue.context import GlueContext
from awsglue.utils import getResolvedOptions
from pyspark.context import SparkContext

args = getResolvedOptions(sys.argv, ["database", "mode", "bucket", "out_key"])
spark = GlueContext(SparkContext()).spark_session
db = "glue_catalog." + args["database"]
if args["mode"] == "build":
    spark.sql(f"CREATE TABLE {db}.orders (id INT, customer STRING, amount BIGINT) USING iceberg")
    spark.sql(f"INSERT INTO {db}.orders VALUES (1, 'north', 10), (2, 'south', 20), (3, 'north', 5)")
    spark.sql(
        f"CREATE MATERIALIZED VIEW {db}.order_totals AS "
        f"SELECT customer, COUNT(*) AS order_count, SUM(amount) AS total FROM {db}.orders GROUP BY customer"
    )
    spark.sql(f"INSERT INTO {db}.orders VALUES (4, 'east', 7)")
else:
    rows = [r.asDict() for r in spark.sql(f"SELECT customer, order_count, total FROM {db}.order_totals").collect()]
    boto3.client("s3").put_object(Bucket=args["bucket"], Key=args["out_key"], Body=json.dumps(rows).encode())
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(ctx, read, done, what: str, floor_s: float = 120.0):
    deadline = time.monotonic() + min(_WAIT_BUDGET_S, max(floor_s, ctx.time_left() - 150.0))
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not finish in time; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _warehouse(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-gluemv-").lower().replace("_", "-")[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drain() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=name, Delete={"Objects": batch})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drain, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _definer_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-gluemv-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "glue:GetCatalog", "glue:GetCatalogs", "glue:GetDatabase", "glue:GetDatabases",
                    "glue:GetTable", "glue:GetTables", "glue:CreateTable", "glue:UpdateTable",
                    "glue:DeleteTable", "cloudwatch:PutMetricData",
                ],
                "Resource": "*",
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
                "Resource": "arn:aws:logs:*:*:*:/aws-glue/*",
            },
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="definer", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="definer"), "NoSuchEntity"))
    return arn


def _run_job(ctx, glue, job: str, arguments: dict) -> dict:
    """Run the job to a terminal state, starting it again only while the new role is not yet assumable."""
    for attempt in range(5):
        run_id = glue.start_job_run(JobName=job, Arguments=arguments)["JobRunId"]

        def settle(rid=run_id) -> None:
            state = glue.get_job_run(JobName=job, RunId=rid)["JobRun"]["JobRunState"]
            if state not in _RUN_TERMINAL:
                glue.batch_stop_job_run(JobName=job, JobRunIds=[rid])
                _poll(ctx, lambda: glue.get_job_run(JobName=job, RunId=rid)["JobRun"]["JobRunState"],
                      lambda st: st in _RUN_TERMINAL, "stopping the job run", floor_s=40.0)

        ctx.on_cleanup(settle)
        result = _poll(ctx, lambda rid=run_id: glue.get_job_run(JobName=job, RunId=rid)["JobRun"],
                       lambda r: r["JobRunState"] in _RUN_TERMINAL, "the job run")
        propagating = "assume role permissions" in result.get("ErrorMessage", "")
        if not propagating or attempt == 4:
            return result
        time.sleep(10.0 * (attempt + 1))
    raise AssertionError("unreachable")


def _view_rows(ctx, glue, s3, job: str, database: str, bucket: str, key: str) -> set:
    """Read the view's stored rows through a job run of its own, as (customer, count, total)."""
    run = _run_job(ctx, glue, job, {
        "--database": database, "--mode": "read", "--bucket": bucket, "--out_key": key,
    })
    assert run["JobRunState"] == "SUCCEEDED", (
        f"the job reading the view ended {run['JobRunState']!r}: {run.get('ErrorMessage')!r}"
    )
    rows = json.loads(s3.get_object(Bucket=bucket, Key=key)["Body"].read())
    return {(r["customer"], r["order_count"], r["total"]) for r in rows}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A full refresh of a materialized view the check's Spark job created runs to SUCCEEDED, names its
    view, definer role and FULL type, lists, and the view then holds the row added after creation.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    account = ctx.client("sts").get_caller_identity()["Account"]

    bucket = _warehouse(ctx, s3)
    role_arn = _definer_role(ctx, iam, bucket)
    s3.put_object(Bucket=bucket, Key="scripts/build_view.py", Body=_SCRIPT.encode())

    database = ctx.unique_name("sim2real_gluemv_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database, "LocationUri": f"s3://{bucket}/warehouse/{database}"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    for table in ("orders", "order_totals"):
        ctx.on_cleanup(_teardown(
            lambda t=table: glue.delete_table(DatabaseName=database, Name=t), "EntityNotFoundException"
        ))

    job = ctx.unique_name("sim2real-gluemv-job-")
    conf = " --conf ".join([
        "spark.sql.extensions=org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions",
        "spark.sql.catalog.glue_catalog=org.apache.iceberg.spark.SparkCatalog",
        "spark.sql.catalog.glue_catalog.type=glue",
        f"spark.sql.catalog.glue_catalog.warehouse=s3://{bucket}/warehouse",
        f"spark.sql.catalog.glue_catalog.glue.region={ctx.region}",
        f"spark.sql.catalog.glue_catalog.glue.id={account}",
        f"spark.sql.catalog.glue_catalog.glue.account-id={account}",
        "spark.sql.defaultCatalog=glue_catalog",
    ])
    glue.create_job(
        Name=job,
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/scripts/build_view.py", "PythonVersion": "3"},
        DefaultArguments={"--enable-glue-datacatalog": "true", "--conf": conf},
        GlueVersion="5.1",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        Timeout=15,
        MaxRetries=0,
        # A run refused while the new role propagates can still hold a slot when it is started again.
        ExecutionProperty={"MaxConcurrentRuns": 3},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    built = _run_job(ctx, glue, job, {
        "--database": database, "--mode": "build", "--bucket": bucket, "--out_key": "unused",
    })
    assert built["JobRunState"] == "SUCCEEDED", (
        f"the job building the view ended {built['JobRunState']!r}: {built.get('ErrorMessage')!r}"
    )
    before = _view_rows(ctx, glue, s3, job, database, bucket, "reads/before.json")
    assert before == {("north", 2, 15), ("south", 1, 20)}, (
        f"before the refresh the view holds {sorted(before)!r}, expected only the rows present at creation"
    )

    started = glue.start_materialized_view_refresh_task_run(
        CatalogId=account, DatabaseName=database, TableName="order_totals", FullRefresh=True
    )
    task_id = started["MaterializedViewRefreshTaskRunId"]
    assert _UUID.match(task_id), f"refresh task run id has an unexpected shape: {task_id!r}"

    def stop_refresh() -> None:
        current = glue.get_materialized_view_refresh_task_run(
            CatalogId=account, MaterializedViewRefreshTaskRunId=task_id
        )["MaterializedViewRefreshTaskRun"]
        if current["Status"] not in _REFRESH_TERMINAL:
            glue.stop_materialized_view_refresh_task_run(
                CatalogId=account, DatabaseName=database, TableName="order_totals"
            )
            _poll(ctx, lambda: glue.get_materialized_view_refresh_task_run(
                CatalogId=account, MaterializedViewRefreshTaskRunId=task_id
            )["MaterializedViewRefreshTaskRun"]["Status"], lambda s: s in _REFRESH_TERMINAL,
                "stopping the refresh", floor_s=40.0)

    ctx.on_cleanup(stop_refresh)

    task = _poll(
        ctx,
        lambda: glue.get_materialized_view_refresh_task_run(
            CatalogId=account, MaterializedViewRefreshTaskRunId=task_id
        )["MaterializedViewRefreshTaskRun"],
        lambda t: t["Status"] in _REFRESH_TERMINAL,
        "the refresh task run",
    )
    assert task["Status"] == "SUCCEEDED", f"the refresh ended {task['Status']!r}: {task.get('ErrorMessage')!r}"
    assert task["MaterializedViewRefreshTaskRunId"] == task_id, f"the run reads id {task['MaterializedViewRefreshTaskRunId']!r}"
    assert (task["DatabaseName"], task["TableName"]) == (database, "order_totals"), (
        f"the run names {task['DatabaseName']!r}.{task['TableName']!r}"
    )
    assert task["Role"] == role_arn, "the refresh ran under a role other than the view's definer role"
    assert task["RefreshType"] == "FULL", f"a FullRefresh request ran as {task['RefreshType']!r}"

    listed = []
    token = None
    while True:
        page = glue.list_materialized_view_refresh_task_runs(
            CatalogId=account, DatabaseName=database, TableName="order_totals",
            **({"NextToken": token} if token else {}),
        )
        listed.extend(r["MaterializedViewRefreshTaskRunId"] for r in page["MaterializedViewRefreshTaskRuns"])
        token = page.get("NextToken")
        if not token:
            break
    assert task_id in listed, f"the view's refresh task runs list {listed!r}, without the started run"

    after = _view_rows(ctx, glue, s3, job, database, bucket, "reads/after.json")
    assert after == {("north", 2, 15), ("south", 1, 20), ("east", 1, 7)}, (
        f"after the refresh the view holds {sorted(after)!r}, expected the east row added before it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
