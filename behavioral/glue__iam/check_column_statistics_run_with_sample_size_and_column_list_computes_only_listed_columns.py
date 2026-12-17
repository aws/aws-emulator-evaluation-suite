"""column-statistics-run-with-sample-size-and-column-list-computes-only-listed-columns."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "column-statistics-run-with-sample-size-and-column-list-computes-only-listed-columns"
GROUP = "column-statistics"
SERVICES = ["glue", "iam"]

_STATS_BUDGET_S = 1200.0
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ROWS = 30
_ZONES = ("alder", "birch", "cedar", "dogwood", "elm")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; it raises itself if ``fn`` succeeds."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {value!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _start_once_role_usable(start):
    """Start the run, retrying while Glue cannot yet assume the new role: 10 tries, backing off."""
    for attempt in range(10):
        try:
            return start()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException",
                                                     "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _terminal(glue, run_id: str, budget_s: float) -> dict:
    """Poll the task run until it reaches a terminal status; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    record: dict = {}
    while True:
        record = glue.get_column_statistics_task_run(
            ColumnStatisticsTaskRunId=run_id)["ColumnStatisticsTaskRun"]
        if record["Status"] in ("SUCCEEDED", "FAILED", "STOPPED"):
            return record
        if time.monotonic() > deadline:
            raise AssertionError(f"the task run stayed {record['Status']!r} for {budget_s}s")
        time.sleep(2)


def _stop_and_wait(glue, db: str, table: str, run_id: str) -> None:
    try:
        glue.stop_column_statistics_task_run(DatabaseName=db, TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ColumnStatisticsTaskNotRunningException",
                                                 "EntityNotFoundException"):
            raise
    _terminal(glue, run_id, 600.0)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """A run started with SampleSize 100 and a ColumnNameList computes exact statistics over every
    row for the listed columns only, under the passed role; a SampleSize above 100 is refused.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-sample-").lower()[:63]
    # us-east-1 is the one Region where CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    lines = [f"{n},{_ZONES[n % len(_ZONES)]},memo {n}" for n in range(1, _ROWS + 1)]
    s3.put_object(Bucket=bucket, Key="sensors/part-0.csv", Body=("\n".join(lines) + "\n").encode())

    role = ctx.unique_name("sim2real-xsvc-sample-svc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "glue.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-sensors", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-sensors"), "NoSuchEntity"))

    db = ctx.unique_name("sim2real_xsvc_sample_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "sensors"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "reading_id", "Type": "bigint"},
                        {"Name": "zone", "Type": "string"},
                        {"Name": "memo", "Type": "string"}],
            "Location": f"s3://{bucket}/sensors/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    listed = ["reading_id", "zone"]

    def start(sample):
        return glue.start_column_statistics_task_run(
            DatabaseName=db, TableName=table, Role=role_arn, ColumnNameList=listed,
            SampleSize=sample)

    run_id = _start_once_role_usable(lambda: start(100.0))["ColumnStatisticsTaskRunId"]
    ctx.on_cleanup(lambda: _stop_and_wait(glue, db, table, run_id))
    budget = min(_STATS_BUDGET_S, (ctx.time_left() or _STATS_BUDGET_S) - 180.0)
    record = _terminal(glue, run_id, budget)
    assert record["Status"] == "SUCCEEDED", (
        f"the run ended {record['Status']!r}: {record.get('ErrorMessage')!r}")
    echoed = (record["SampleSize"], record["ColumnNameList"], record["Role"])
    assert echoed == (100.0, listed, role_arn), (
        f"the run reports sample size, columns, role-match {echoed[:2]!r}, "
        f"{echoed[2] == role_arn!r}")

    stats = glue.get_column_statistics_for_table(DatabaseName=db, TableName=table,
                                                 ColumnNames=["reading_id", "zone", "memo"])
    by_name = {c["ColumnName"]: c["StatisticsData"] for c in stats["ColumnStatisticsList"]}
    assert sorted(by_name) == listed, f"statistics exist for {sorted(by_name)!r}, expected {listed!r}"
    longs = by_name["reading_id"]["LongColumnStatisticsData"]
    got = (longs["MinimumValue"], longs["MaximumValue"], longs["NumberOfNulls"])
    assert got == (1, _ROWS, 0), f"reading_id (min, max, nulls) is {got!r}, expected (1, {_ROWS}, 0)"
    strings = by_name["zone"]["StringColumnStatisticsData"]
    assert (strings["NumberOfNulls"], strings["MaximumLength"]) == (0, len("dogwood")), (
        f"zone (nulls, max length) is {(strings['NumberOfNulls'], strings['MaximumLength'])!r}")
    unlisted = [e["ColumnName"] for e in stats["Errors"]]
    assert unlisted == ["memo"], f"the read reports errors for {unlisted!r}, expected only memo"

    code, message = _rejection(lambda: start(101.0))
    assert (code, message) == ("ValidationException", (
        "1 validation error detected: Value '101.0' at 'sampleSize' failed to satisfy "
        "constraint: Member must have value less than or equal to 100")), (
        f"a SampleSize of 101 was answered {code!r}: {message!r}")
    runs = glue.get_column_statistics_task_runs(DatabaseName=db, TableName=table)
    ids = [r["ColumnStatisticsTaskRunId"] for r in runs["ColumnStatisticsTaskRuns"]]
    assert ids == [run_id], f"after the refused start the table lists {len(ids)} run(s), expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
