"""import-labels-from-empty-label-file-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-labels-from-empty-label-file-rejected"
GROUP = "ml-transforms"
SERVICES = ["glue", "iam", "s3"]

_SERVICE_ROLE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_LABEL_KEY = "teaching/labels.csv"
# Four people, two of whom are the same person spelled twice: two labeling sets, one match pair.
_PEOPLE = [("p1", "Ana Lima"), ("p2", "Ana  Lima"), ("p3", "Bo Chen"), ("p4", "Kai Ito")]
_LABEL_ROWS = [("set-a", "m1", "p1", "Ana Lima"), ("set-a", "m1", "p2", "Ana  Lima"),
               ("set-b", "m2", "p3", "Bo Chen"), ("set-b", "m3", "p4", "Kai Ito")]
_ROLE_NOT_YET_USABLE = ("Cannot access the label file", "Cannot use IAM role provided in the transform")
_FINISHED = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}


def _refusal(call):
    """(code, message) of the refusal ``call`` meets; a success raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, finished, budget_s: float, label: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if finished(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} did not finish within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-behav-emptylbl-").lower()[:63]
    config = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **config)

    def drain_and_drop() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drain_and_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-behav-emptylbl-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_ROLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_ROLE_POLICY), "NoSuchEntity"))
    reads = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]})
    iam.put_role_policy(RoleName=name, PolicyName="read-own-bucket", PolicyDocument=reads)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-own-bucket"), "NoSuchEntity"))
    return arn


def _people_table(ctx, glue, bucket: str):
    database = ctx.unique_name("sim2real_behav_emptylbl_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database, "Description": "sim2real people records"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "people",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "person_id", "Type": "string"}, {"Name": "full_name", "Type": "string"}],
            "Location": f"s3://{bucket}/people/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="people"),
                             "EntityNotFoundException"))
    return database


def _matcher(ctx, glue, database: str, role_arn: str) -> str:
    """A FindMatches transform; a refusal of the brand-new role is retried until IAM serves it."""
    request = {
        "Name": ctx.unique_name("sim2real-behav-emptylbl-"),
        "InputRecordTables": [{"DatabaseName": database, "TableName": "people"}],
        "Parameters": {"TransformType": "FIND_MATCHES",
                       "FindMatchesParameters": {"PrimaryKeyColumnName": "person_id"}},
        "Role": role_arn,
        "GlueVersion": "2.0",
        "MaxCapacity": 2.0,
        "Tags": {"sim2real": CHECK},
    }
    for attempt in range(10):
        try:
            transform_id = glue.create_ml_transform(**request)["TransformId"]
            break
        except ClientError as exc:
            if attempt == 9 or exc.response["Error"]["Code"] not in (
                    "AccessDeniedException", "InvalidInputException"):
                raise
            time.sleep(min(2 ** attempt, 15))
    assert isinstance(transform_id, str) and re.fullmatch(r"tfm-[0-9a-f]{40}", transform_id), (
        f"CreateMLTransform returned a TransformId of {len(str(transform_id))} characters, not tfm- and 40 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=transform_id),
                             "EntityNotFoundException"))
    return transform_id


def _import_runs(glue, transform_id: str) -> list:
    runs, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = glue.get_ml_task_runs(TransformId=transform_id,
                                     Filter={"TaskRunType": "IMPORT_LABELS"}, **extra)
        runs.extend(page.get("TaskRuns", []))
        token = page.get("NextToken")
        if not token:
            return runs


def _import_refusal(glue, transform_id: str, uri: str):
    """The refusal of an import from ``uri``, waiting out the role's read grant reaching Glue."""
    for attempt in range(10):
        code, message = _refusal(lambda: glue.start_import_labels_task_run(
            TransformId=transform_id, InputS3Path=uri, ReplaceAllLabels=True))
        # Both refusals name the transform's role before IAM serves its new grants to Glue.
        if code != "InvalidInputException" or not message.startswith(_ROLE_NOT_YET_USABLE):
            return code, message
        time.sleep(min(2 ** attempt, 15))
    raise RuntimeError(
        f"Glue still could not use the transform's role after 10 import attempts: {code!r} {message!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """A label import from a zero-byte label file is refused and records no import run; once the
    same object holds labels, the identical import succeeds and the transform counts them.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/exceptions-machine-learning.html
    """
    glue, s3, iam = ctx.client("glue"), ctx.client("s3"), ctx.client("iam")

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="people/part-0.csv",
                  Body="".join(f"{pid},{name}\n" for pid, name in _PEOPLE).encode())
    s3.put_object(Bucket=bucket, Key=_LABEL_KEY, Body=b"")
    held = s3.head_object(Bucket=bucket, Key=_LABEL_KEY)["ContentLength"]
    assert held == 0, f"the label object holds {held!r} bytes before the import, expected 0"

    role_arn = _role(ctx, iam, bucket)
    database = _people_table(ctx, glue, bucket)
    transform_id = _matcher(ctx, glue, database, role_arn)
    uri = f"s3://{bucket}/{_LABEL_KEY}"

    code, message = _import_refusal(glue, transform_id, uri)
    assert (code, message) == ("InvalidInputException", "Invalid label file of size 0"), (
        f"importing a zero-byte label file answered {code!r} {message!r}"
    )
    assert _import_runs(glue, transform_id) == [], (
        f"the refused import left import runs: {_import_runs(glue, transform_id)!r}"
    )
    untaught = glue.get_ml_transform(TransformId=transform_id)
    assert untaught["LabelCount"] == 0, f"the refused import left LabelCount {untaught['LabelCount']!r}"

    lines = ["labeling_set_id,label,person_id,full_name"]
    lines += [",".join(row) for row in _LABEL_ROWS]
    s3.put_object(Bucket=bucket, Key=_LABEL_KEY, Body=("\n".join(lines) + "\n").encode())
    run_id = glue.start_import_labels_task_run(
        TransformId=transform_id, InputS3Path=uri, ReplaceAllLabels=True)["TaskRunId"]
    assert isinstance(run_id, str) and re.fullmatch(r"tsk-[0-9a-f]{40}", run_id), (
        f"StartImportLabelsTaskRun returned a TaskRunId of {len(str(run_id))} characters, not tsk- and 40 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: _wait(
        lambda: glue.get_ml_task_run(TransformId=transform_id, TaskRunId=run_id)["Status"],
        lambda s: s in _FINISHED, 600, "the import run"), "EntityNotFoundException"))
    done = _wait(lambda: glue.get_ml_task_run(TransformId=transform_id, TaskRunId=run_id),
                 lambda r: r["Status"] in _FINISHED, max(120.0, (ctx.time_left() or 900.0) - 120), "the import run")
    assert done["Status"] == "SUCCEEDED", (
        f"the import from the filled label file ended {done['Status']!r}: {done.get('ErrorString')!r}"
    )
    assert done["Properties"]["TaskType"] == "IMPORT_LABELS", (
        f"the accepted run has TaskType {done['Properties'].get('TaskType')!r}"
    )
    assert [r["TaskRunId"] for r in _import_runs(glue, transform_id)] == [run_id], (
        "the transform lists import runs other than the accepted one"
    )
    taught = glue.get_ml_transform(TransformId=transform_id)
    assert taught["LabelCount"] == len(_LABEL_ROWS), (
        f"the transform counts {taught['LabelCount']!r} labels, expected {len(_LABEL_ROWS)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
