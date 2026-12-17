"""export-labels-output-path-without-s3-scheme-rejected."""
from __future__ import annotations

import csv
import io
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-labels-output-path-without-s3-scheme-rejected"
GROUP = "ml-transforms"
SERVICES = ["glue", "s3"]

_GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TASK_DONE = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}
_RECORDS = [("r1", "harbor lane"), ("r2", "harbour lane"), ("r3", "mill road"), ("r4", "mill rd")]
_LABELS = [
    {"id": "r1", "name": "harbor lane", "labeling_set_id": "set-a", "label": "g1"},
    {"id": "r2", "name": "harbour lane", "labeling_set_id": "set-a", "label": "g1"},
    {"id": "r3", "name": "mill road", "labeling_set_id": "set-b", "label": "g2"},
    {"id": "r4", "name": "mill rd", "labeling_set_id": "set-b", "label": "g2"},
]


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


def _error(call):
    """``(code, message)`` of the refusal ``call`` raises; raises itself if the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _settle(read, done, what, budget_s=600.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _storage(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-lblx-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def purge():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=name, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(purge, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _catalog_table(ctx, glue, bucket):
    db = ctx.unique_name("sim2real_xsvc_lblx_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "addresses"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "string"}, {"Name": "name", "Type": "string"}],
            "Location": f"s3://{bucket}/records/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    return db, table


def _transform_role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-xsvc-lblx-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY),
                             "NoSuchEntity"))
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="label-files", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="label-files"),
                             "NoSuchEntity"))
    return arn


def _transform(ctx, glue, db, table, role_arn):
    """Create the FindMatches transform, retrying only while the new role is not yet usable."""
    for attempt in range(10):
        try:
            tid = glue.create_ml_transform(
                Name=ctx.unique_name("sim2real-xsvc-lblx-"),
                InputRecordTables=[{"DatabaseName": db, "TableName": table}],
                Parameters={"TransformType": "FIND_MATCHES",
                            "FindMatchesParameters": {"PrimaryKeyColumnName": "id"}},
                Role=role_arn,
                Tags={"sim2real": CHECK},
            )["TransformId"]
            break
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] not in (
                    "AccessDeniedException", "InvalidInputException"):
                raise
            time.sleep(min(2 ** attempt, 16))
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=tid),
                             "EntityNotFoundException"))
    return tid


def _start_import(glue, tid, uri, replace):
    """Start a label import; the role's new S3 grant may not be served yet, so that refusal retries."""
    for attempt in range(10):
        try:
            return glue.start_import_labels_task_run(
                TransformId=tid, InputS3Path=uri, ReplaceAllLabels=replace)["TaskRunId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or not err.get(
                    "Message", "").startswith("Cannot access the label file"):
                raise
            time.sleep(min(2 ** attempt, 16))


def _shaped(run_id):
    """``run_id`` once it has the task run id shape."""
    assert re.fullmatch(r"tsk-[0-9a-f]{40}", run_id), f"TaskRunId {run_id!r} is not tsk- and 40 hex digits"
    return run_id


def _task(glue, tid, run_id):
    return _settle(lambda: glue.get_ml_task_run(TransformId=tid, TaskRunId=run_id),
                   lambda t: t["Status"] in _TASK_DONE, f"task run {run_id} terminal")


def _export_runs(glue, tid):
    runs, token = [], None
    while True:
        kwargs = {"TransformId": tid, "Filter": {"TaskRunType": "EXPORT_LABELS"}}
        if token:
            kwargs["NextToken"] = token
        page = glue.get_ml_task_runs(**kwargs)
        runs.extend(page.get("TaskRuns", []))
        token = page.get("NextToken")
        if not token:
            return runs


def _label_pairs(s3, bucket, prefix):
    found = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith("/"):
                continue
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
            found |= {(row["id"], row["label"]) for row in csv.DictReader(io.StringIO(text))}
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartExportLabelsTaskRun refuses an OutputS3Path that is not an s3:// URI and starts no task
    run, while the same bucket and prefix written as an s3:// URI exports the labels there.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_StartExportLabelsTaskRun.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _storage(ctx, s3)
    s3.put_object(Bucket=bucket, Key="records/part-0.csv",
                  Body="\n".join(f"{i},{n}" for i, n in _RECORDS).encode())
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["id", "name", "labeling_set_id", "label"])
    writer.writeheader()
    writer.writerows(_LABELS)
    s3.put_object(Bucket=bucket, Key="truth/labels.csv", Body=buf.getvalue().encode())

    db, table = _catalog_table(ctx, glue, bucket)
    role_arn = _transform_role(ctx, iam, bucket)
    tid = _transform(ctx, glue, db, table, role_arn)

    imported = _task(glue, tid, _shaped(_start_import(glue, tid, f"s3://{bucket}/truth/labels.csv", True)))
    assert imported["Status"] == "SUCCEEDED", (
        f"label import ended {imported['Status']!r}: {imported.get('ErrorString')!r}"
    )

    bad_path = f"{bucket}/schemeless/"
    got = _error(lambda: glue.start_export_labels_task_run(TransformId=tid, OutputS3Path=bad_path))
    code, message = got
    assert code == "InvalidInputException", f"schemeless OutputS3Path answered {got!r}"
    # The message ends with the path sent, which holds the run's unique bucket name.
    assert message.startswith("Invalid S3 URI: no hostname: ") and message.endswith("/schemeless/"), (
        f"schemeless OutputS3Path refused with message {message!r}"
    )
    assert _export_runs(glue, tid) == [], (
        f"a refused export left task runs: {[r.get('TaskRunId') for r in _export_runs(glue, tid)]!r}"
    )

    good_path = f"s3://{bad_path}"
    exported = _task(glue, tid, _shaped(glue.start_export_labels_task_run(
        TransformId=tid, OutputS3Path=good_path)["TaskRunId"]))
    assert exported["Status"] == "SUCCEEDED", (
        f"s3:// export ended {exported['Status']!r}: {exported.get('ErrorString')!r}"
    )
    listed = [r["TaskRunId"] for r in _export_runs(glue, tid)]
    assert listed == [exported["TaskRunId"]], (
        f"export task runs listed {listed!r}, expected only the s3:// export"
    )
    pairs = _label_pairs(s3, bucket, "schemeless/")
    want_pairs = {(row["id"], row["label"]) for row in _LABELS}
    assert pairs == want_pairs, f"exported labels {sorted(pairs)!r}, expected {sorted(want_pairs)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
