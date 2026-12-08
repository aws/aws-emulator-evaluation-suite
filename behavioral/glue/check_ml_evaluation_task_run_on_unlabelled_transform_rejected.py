"""ml-evaluation-task-run-on-unlabelled-transform-rejected."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-evaluation-task-run-on-unlabelled-transform-rejected"
GROUP = "ml-transforms"
SERVICES = ["glue", "s3", "iam"]

_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}
_TASK_RUN_ID = re.compile(r"^tsk-[0-9a-f]{40}$")

# Ten customers, each recorded twice with a spelling variant; each labeling set holds two
# customers, so every set carries one matching pair per label and one non-match across labels.
_PEOPLE = [
    ("Avery Lindqvist", "Avery Lindquist", "Portland"),
    ("Bruno Castellanos", "Bruno Castellano", "Tucson"),
    ("Celia Okonkwo", "Celia Okonkow", "Raleigh"),
    ("Dmitri Halvorsen", "Dmitri Halverson", "Boise"),
    ("Esther Nakamura", "Esther Nakamora", "Fresno"),
    ("Farid Benali", "Farid Ben Ali", "Omaha"),
    ("Greta Vasquez", "Greta Vazquez", "Spokane"),
    ("Hiro Tanaka", "Hiroshi Tanaka", "Tulsa"),
    ("Ingrid Mbeki", "Ingrid Mbekki", "Reno"),
    ("Jonah Abernathy", "Jonah Abernethy", "Akron"),
]


def _records():
    rows = []
    for n, (name, variant, city) in enumerate(_PEOPLE):
        for k, spelled in enumerate((name, variant)):
            rows.append({
                "id": f"r{n:02d}{k}",
                "full_name": spelled,
                "city": city,
                "labeling_set_id": f"set{n // 2}",
                "label": f"person{n}",
            })
    return rows


def _csv(rows, fields) -> bytes:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode()


def _error(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-mleval-").lower().replace("_", "-")[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_remove() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_remove, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-mleval-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_POLICY), "NoSuchEntity"))
    bucket_access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(bucket_access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _make_table(ctx, glue, bucket: str):
    database = ctx.unique_name("sim2real_mleval_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "customers"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [
                    {"Name": "id", "Type": "string"},
                    {"Name": "full_name", "Type": "string"},
                    {"Name": "city", "Type": "string"},
                ],
                "Location": f"s3://{bucket}/customers/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))
    return database, table


def _while_role_propagates(call):
    """Run ``call``, retrying while Glue cannot yet use a newly created role (IAM propagation)."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            error = exc.response["Error"]
            propagating = error["Code"] == "AccessDeniedException" or (
                error["Code"] == "InvalidInputException" and "role" in error.get("Message", "").lower()
            )
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _make_transform(ctx, glue, database: str, table: str, role_arn: str) -> str:
    transform_id = _while_role_propagates(lambda: glue.create_ml_transform(
        Name=ctx.unique_name("sim2real-mleval-"),
        InputRecordTables=[{"DatabaseName": database, "TableName": table}],
        Parameters={
            "TransformType": "FIND_MATCHES",
            "FindMatchesParameters": {"PrimaryKeyColumnName": "id"},
        },
        Role=role_arn,
        GlueVersion="2.0",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        Timeout=20,
        MaxRetries=0,
        Tags={"sim2real": CHECK},
    ))["TransformId"]
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_ml_transform(TransformId=transform_id), "EntityNotFoundException"
    ))
    return transform_id


def _await_run(ctx, glue, transform_id: str, run_id: str, floor_s: float = 60.0) -> dict:
    deadline = time.monotonic() + max(floor_s, ctx.time_left() - 120.0)
    delay = 2.0
    while True:
        run = glue.get_ml_task_run(TransformId=transform_id, TaskRunId=run_id)
        if run["Status"] in _TERMINAL:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"task run stayed {run['Status']!r} past its wait: {run!r}")
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _await_running(ctx, glue, transform_id: str, run_id: str) -> dict:
    """Wait until the run has left STARTING, so a cancel reaches a run that is executing."""
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 180.0)
    while True:
        run = glue.get_ml_task_run(TransformId=transform_id, TaskRunId=run_id)
        if run["Status"] != "STARTING":
            return run
        if time.monotonic() > deadline:
            raise AssertionError(f"task run stayed STARTING past its wait: {run!r}")
        time.sleep(2.0)


def _settle_run(ctx, glue, transform_id: str, run_id: str) -> None:
    """Stop the run if it is still going and wait for a terminal state before its transform goes."""
    current = glue.get_ml_task_run(TransformId=transform_id, TaskRunId=run_id)["Status"]
    if current not in _TERMINAL:
        _await_running(ctx, glue, transform_id, run_id)
        try:
            glue.cancel_ml_task_run(TransformId=transform_id, TaskRunId=run_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException":
                raise
    _await_run(ctx, glue, transform_id, run_id, floor_s=180.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """StartMLEvaluationTaskRun on a FindMatches transform with no labels is refused as not ready and
    starts no run; once labels are imported the same call starts an EVALUATION run.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _make_bucket(ctx, s3)
    role_arn = _make_role(ctx, iam, bucket)
    rows = _records()
    s3.put_object(Bucket=bucket, Key="customers/part-0.csv", Body=_csv(rows, ["id", "full_name", "city"]))
    s3.put_object(
        Bucket=bucket,
        Key="labels/taught.csv",
        Body=_csv(rows, ["labeling_set_id", "label", "id", "full_name", "city"]),
    )
    database, table = _make_table(ctx, glue, bucket)
    transform_id = _make_transform(ctx, glue, database, table, role_arn)

    fresh = glue.get_ml_transform(TransformId=transform_id)
    assert (fresh["Status"], fresh["LabelCount"]) == ("NOT_READY", 0), (
        f"a new transform reads Status {fresh['Status']!r} LabelCount {fresh['LabelCount']!r}"
    )
    code, message = _error(lambda: glue.start_ml_evaluation_task_run(TransformId=transform_id))
    assert (code, message) == (
        "MLTransformNotReadyException",
        "This operation can only be applied to a transform that is in a READY state",
    ), f"evaluating an unlabelled transform gave {code!r} {message!r}"
    runs = glue.get_ml_task_runs(TransformId=transform_id)["TaskRuns"]
    assert runs == [], f"the refused evaluation left task runs behind: {runs!r}"

    import_id = _while_role_propagates(lambda: glue.start_import_labels_task_run(
        TransformId=transform_id, InputS3Path=f"s3://{bucket}/labels/taught.csv", ReplaceAllLabels=True
    ))["TaskRunId"]
    ctx.on_cleanup(lambda: _settle_run(ctx, glue, transform_id, import_id))
    imported = _await_run(ctx, glue, transform_id, import_id)
    assert imported["Status"] == "SUCCEEDED", f"label import ended {imported['Status']!r}: {imported!r}"
    taught = glue.get_ml_transform(TransformId=transform_id)
    assert taught["LabelCount"] == len(rows), (
        f"transform holds LabelCount {taught['LabelCount']!r}, expected {len(rows)} imported labels"
    )

    eval_id = glue.start_ml_evaluation_task_run(TransformId=transform_id)["TaskRunId"]
    ctx.on_cleanup(lambda: _settle_run(ctx, glue, transform_id, eval_id))
    assert _TASK_RUN_ID.match(eval_id), f"TaskRunId has an unexpected shape: {eval_id!r}"
    control = glue.get_ml_task_run(TransformId=transform_id, TaskRunId=eval_id)
    assert control["Properties"]["TaskType"] == "EVALUATION", (
        f"the control run's TaskType is {control['Properties'].get('TaskType')!r}, expected 'EVALUATION'"
    )
    # The control run is stopped once it executes, before it does any work.
    _await_running(ctx, glue, transform_id, eval_id)
    glue.cancel_ml_task_run(TransformId=transform_id, TaskRunId=eval_id)
    ended = _await_run(ctx, glue, transform_id, eval_id)
    assert ended["Status"] == "STOPPED", f"the cancelled control run ended {ended['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
