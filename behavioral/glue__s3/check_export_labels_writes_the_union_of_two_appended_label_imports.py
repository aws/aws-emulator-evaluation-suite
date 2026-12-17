"""export-labels-writes-the-union-of-two-appended-label-imports."""
from __future__ import annotations

import csv
import io
import json
import re
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-labels-writes-the-union-of-two-appended-label-imports"
GROUP = "ml-transforms"
SERVICES = ["glue", "s3"]

_GLUE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_FINISHED = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}
_PEOPLE = [("p1", "Ana Lima"), ("p2", "Anna Lima"), ("p3", "Joao Reis"), ("p4", "Joan Reis"),
           ("p5", "Kai Moss")]
_FIRST_BATCH = [("p1", "Ana Lima", "batch-one", "m1"), ("p2", "Anna Lima", "batch-one", "m1"),
                ("p5", "Kai Moss", "batch-one", "m2")]
_SECOND_BATCH = [("p3", "Joao Reis", "batch-two", "m3"), ("p4", "Joan Reis", "batch-two", "m4")]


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


def _until(read, done, what, budget_s=600.0):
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


def _new_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-xsvc-lblu-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def remove():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=name, Delete={"Objects": batch})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _label_file(s3, bucket, key, rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["id", "name", "labeling_set_id", "label"])
    w.writerows(rows)
    s3.put_object(Bucket=bucket, Key=key, Body=out.getvalue().encode())
    return f"s3://{bucket}/{key}"


def _people_table(ctx, glue, bucket):
    db = ctx.unique_name("sim2real_xsvc_lblu_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": "people",
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "string"}, {"Name": "name", "Type": "string"}],
            "Location": f"s3://{bucket}/people/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name="people"),
                             "EntityNotFoundException"))
    return db


def _role(ctx, iam, bucket):
    name = ctx.unique_name("sim2real-xsvc-lblu-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_GLUE_ROLE_POLICY),
                             "NoSuchEntity"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
    }]}
    iam.put_role_policy(RoleName=name, PolicyName="labels-rw", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="labels-rw"),
                             "NoSuchEntity"))
    return arn


def _find_matches(ctx, glue, db, role_arn):
    """Create the transform; only a not-yet-usable new role is retried."""
    for attempt in range(10):
        try:
            tid = glue.create_ml_transform(
                Name=ctx.unique_name("sim2real-xsvc-lblu-"),
                InputRecordTables=[{"DatabaseName": db, "TableName": "people"}],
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


def _finish(glue, tid, run_id, what):
    assert re.fullmatch(r"tsk-[0-9a-f]{40}", run_id), (
        f"{what} TaskRunId {run_id!r} is not tsk- and 40 hex digits"
    )
    task = _until(lambda: glue.get_ml_task_run(TransformId=tid, TaskRunId=run_id),
                  lambda t: t["Status"] in _FINISHED, f"{what} terminal")
    assert task["Status"] == "SUCCEEDED", (
        f"{what} ended {task['Status']!r}, expected SUCCEEDED: {task.get('ErrorString')!r}"
    )
    return task


def _exported(s3, bucket, prefix):
    rows = set()
    keys = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys += [o["Key"] for o in page.get("Contents", []) if not o["Key"].endswith("/")]
    for key in keys:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode()
        rows |= {(r["id"], r["labeling_set_id"], r["label"]) for r in csv.DictReader(io.StringIO(body))}
    return keys, rows


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """A label import with ReplaceAllLabels false adds to the labels a FindMatches transform holds,
    so StartExportLabelsTaskRun then writes every label of both imports to the S3 path.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_StartImportLabelsTaskRun.html
    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_StartExportLabelsTaskRun.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = _new_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="people/part-0.csv",
                  Body="\n".join(f"{i},{n}" for i, n in _PEOPLE).encode())
    first_uri = _label_file(s3, bucket, "labels/first.csv", _FIRST_BATCH)
    second_uri = _label_file(s3, bucket, "labels/second.csv", _SECOND_BATCH)

    db = _people_table(ctx, glue, bucket)
    role_arn = _role(ctx, iam, bucket)
    tid = _find_matches(ctx, glue, db, role_arn)

    _finish(glue, tid, _start_import(glue, tid, first_uri, True), "first import")
    _finish(glue, tid, _start_import(glue, tid, second_uri, False), "second import")

    prefix = "export/all-labels/"
    target = f"s3://{bucket}/{prefix}"
    export_id = glue.start_export_labels_task_run(TransformId=tid, OutputS3Path=target)["TaskRunId"]
    props = _finish(glue, tid, export_id, "label export").get("Properties", {})
    assert props.get("TaskType") == "EXPORT_LABELS", (
        f"export task run Properties.TaskType is {props.get('TaskType')!r}, expected 'EXPORT_LABELS'"
    )
    echoed = props.get("ExportLabelsTaskRunProperties", {}).get("OutputS3Path", "")

    keys, rows = _exported(s3, bucket, prefix)
    assert keys, f"the export wrote no object under {prefix!r}"
    # The task run records the URI of the object it wrote under the requested prefix.
    where = urllib.parse.urlsplit(echoed)
    assert (where.scheme, where.netloc) == ("s3", bucket) and where.path[1:] in keys, (
        f"export task run records OutputS3Path {echoed!r}; objects under the prefix {keys!r}"
    )
    want = {(i, s, label) for i, _n, s, label in _FIRST_BATCH + _SECOND_BATCH}
    assert rows == want, (
        f"exported (id, labeling_set_id, label) rows {sorted(rows)!r}, expected both imports "
        f"{sorted(want)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
