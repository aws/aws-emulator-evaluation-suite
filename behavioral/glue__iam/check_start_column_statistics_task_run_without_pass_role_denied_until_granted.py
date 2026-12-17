"""start-column-statistics-task-run-without-pass-role-denied-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-column-statistics-task-run-without-pass-role-denied-until-granted"
GROUP = "permissions"
SERVICES = ["glue", "iam"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_GLUE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ROWS = 24
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED"}
_RUN_BUDGET_S = 1200.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retry_denied(fn, *, code: str = "AccessDeniedException", attempts: int = 10):
    """Call ``fn`` until IAM propagation stops answering ``code``."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-colstat-")
    kw = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=name, **kw)

    def empty_and_delete() -> None:
        listed = s3.list_objects_v2(Bucket=name).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _role(ctx, iam, prefix: str, trust_principal: dict) -> tuple[str, str]:
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _inline(ctx, iam, role: str, policy: str, statements: list) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity"))


def _settle_run(glue, run_id: str, budget_s: float) -> dict:
    """Poll the task run to a terminal status, raising when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = glue.get_column_statistics_task_run(ColumnStatisticsTaskRunId=run_id)
        task = got["ColumnStatisticsTaskRun"]
        if task["Status"] in _TERMINAL:
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task run still {task['Status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _stop_and_settle(glue, db: str, table: str, run_id: str) -> None:
    task = glue.get_column_statistics_task_run(ColumnStatisticsTaskRunId=run_id)
    if task["ColumnStatisticsTaskRun"]["Status"] not in _TERMINAL:
        try:
            glue.stop_column_statistics_task_run(DatabaseName=db, TableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ColumnStatisticsTaskNotRunningException":
                raise
    _settle_run(glue, run_id, 600.0)



def _as_caller(ctx, sts, role_arn: str, session: str, retry):
    """A Glue client signing as a fresh session of ``role_arn``."""
    creds = retry(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName=session), code="AccessDenied")["Credentials"]
    return ctx.client("glue", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _once_permitted(ctx, sts, role_arn: str, prefix: str, retry, call):
    """``call`` a fresh caller session until a newly granted permission is honoured."""
    delay = 2.0
    for attempt in range(10):
        client = _as_caller(ctx, sts, role_arn, ctx.unique_name(prefix), retry)
        try:
            return call(client)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """StartColumnStatisticsTaskRun is refused when the caller may not iam:PassRole the Role it names,
    starts no run, and once PassRole is granted the same request runs and the table gains statistics.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/column-stats-prereqs.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = _bucket(ctx, s3)
    body = "".join(f"{n},{'north' if n % 3 else 'south'}\n" for n in range(1, _ROWS + 1))
    s3.put_object(Bucket=bucket, Key="readings/part-0.csv", Body=body.encode())

    db = ctx.unique_name("sim2real_xsvc_colstat_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "reading_id", "Type": "bigint"}, {"Name": "zone", "Type": "string"}],
            "Location": f"s3://{bucket}/readings/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })

    stats_role, stats_arn = _role(ctx, iam, "sim2real-xsvc-colstat-svc-",
                                  {"Service": "glue.amazonaws.com"})
    iam.attach_role_policy(RoleName=stats_role, PolicyArn=_GLUE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=stats_role, PolicyArn=_GLUE_POLICY), "NoSuchEntity"))
    _inline(ctx, iam, stats_role, "read-table-data", [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])

    caller_role, caller_arn = _role(ctx, iam, "sim2real-xsvc-colstat-caller-",
                                    {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    glue_actions = {"Effect": "Allow", "Resource": "*", "Action": [
        "glue:GetTable", "glue:StartColumnStatisticsTaskRun"]}
    _inline(ctx, iam, caller_role, "start-stats", [glue_actions])

    session = ctx.unique_name("sim2real-colstat-")
    caller_glue = _as_caller(ctx, sts, caller_arn, session, _retry_denied)
    # The caller's own Glue permissions are effective before the PassRole refusal is sent.
    _retry_denied(lambda: caller_glue.get_table(DatabaseName=db, Name=table))

    def start(client):
        return client.start_column_statistics_task_run(
            DatabaseName=db, TableName=table, Role=stats_arn, ColumnNameList=["reading_id"])

    code, message = _refusal(lambda: start(caller_glue))
    # Only the denied action and resource are graded; the caller's session and the
    # policy-type clause vary with the principal.
    denied = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    assert (code, denied) == ("AccessDeniedException", f"iam:PassRole on resource: {stats_arn}"), (
        f"a caller without iam:PassRole on the stats role was answered {code!r}, "
        f"denying {denied!r}"
    )
    runs = glue.get_column_statistics_task_runs(DatabaseName=db, TableName=table)
    assert runs["ColumnStatisticsTaskRuns"] == [], (
        f"the refused start still left {len(runs['ColumnStatisticsTaskRuns'])} task run(s)"
    )

    _inline(ctx, iam, caller_role, "pass-stats-role", [{
        "Effect": "Allow", "Action": "iam:PassRole", "Resource": stats_arn}])
    started = _once_permitted(ctx, sts, caller_arn, "sim2real-colstat-", _retry_denied, start)
    run_id = started["ColumnStatisticsTaskRunId"]
    ctx.on_cleanup(lambda: _stop_and_settle(glue, db, table, run_id))

    task = _settle_run(glue, run_id, min(_RUN_BUDGET_S, (ctx.time_left() or _RUN_BUDGET_S) - 120.0))
    assert task["Status"] == "SUCCEEDED", (
        f"the run started with the passed role ended {task['Status']!r}: {task.get('ErrorMessage')!r}"
    )
    assert task["Role"] == stats_arn, "the task run does not report the role it was started with"

    stats = glue.get_column_statistics_for_table(
        DatabaseName=db, TableName=table, ColumnNames=["reading_id", "zone"])
    by_name = {c["ColumnName"]: c["StatisticsData"] for c in stats["ColumnStatisticsList"]}
    assert set(by_name) == {"reading_id"}, (
        f"statistics exist for {sorted(by_name)}, expected only the requested reading_id column"
    )
    longs = by_name["reading_id"]["LongColumnStatisticsData"]
    seen = (longs["MinimumValue"], longs["MaximumValue"], longs["NumberOfNulls"])
    assert seen == (1, _ROWS, 0), (
        f"reading_id statistics (min, max, nulls) are {seen!r}, expected (1, {_ROWS}, 0)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
