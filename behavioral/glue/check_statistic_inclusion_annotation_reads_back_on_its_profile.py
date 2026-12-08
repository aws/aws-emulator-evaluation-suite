"""statistic-inclusion-annotation-reads-back-on-its-profile."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "statistic-inclusion-annotation-reads-back-on-its-profile"
GROUP = "data-quality"
SERVICES = ["glue"]

_ROWS = 4
_PROFILE_RE = re.compile(r"^dqprofile-[0-9a-f]+$")
_STATISTIC_RE = re.compile(r"^st-[0-9a-f]+$")
_RESULT_RE = re.compile(r"^dqresult-[0-9a-f]+$")
_RUN_RE = re.compile(r"^dqrun-[0-9a-f]+$")
_WAIT_BUDGET_S = 600.0
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT")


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


def _wait_for(ctx, probe, done, what: str, *, floor_s: float = 30.0, interval_s: float = 2.0):
    """Poll ``probe()`` until ``done(value)``, within the check's remaining budget; raise otherwise."""
    left = ctx.time_left()
    budget = max(floor_s, min(_WAIT_BUDGET_S, (left - 45.0) if left is not None else _WAIT_BUDGET_S))
    deadline = time.monotonic() + budget
    last = None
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
    name = ctx.unique_name("sim2real-dqann-").lower()
    if ctx.region == "us-east-1":  # us-east-1 takes no LocationConstraint
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _service_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dqann-role-")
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
    read_data = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-table-data", PolicyDocument=json.dumps(read_data))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-table-data"), "NoSuchEntity")
    )
    return arn


def _table(ctx, bucket: str) -> tuple[str, str]:
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    body = "".join(f"{i},item{i}\n" for i in range(1, _ROWS + 1))
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=body.encode())
    database = ctx.unique_name("sim2real_dqann_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"}],
                "Location": f"s3://{bucket}/rows/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException")
    )
    return database, table


def _start_run(glue, database: str, table: str, role_arn: str, ruleset: str) -> str:
    """Start the evaluation; a freshly created role can take a few seconds to become assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return glue.start_data_quality_ruleset_evaluation_run(
                DataSource={"GlueTable": {"DatabaseName": database, "TableName": table}},
                Role=role_arn,
                RulesetNames=[ruleset],
                NumberOfWorkers=2,
                Timeout=30,
            )["RunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _stop_run(ctx, glue, run_id: str) -> None:
    """Leave the run terminal before its role and table go away."""
    status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
    if status not in _TERMINAL:
        glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    _wait_for(
        ctx,
        lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"],
        lambda s: s in _TERMINAL,
        "the evaluation run reaching a terminal state",
        floor_s=120.0,
    )


def _annotations(glue, statistic_id: str) -> list:
    """Every annotation of one statistic; the listing takes either id, never both."""
    items = []
    kwargs = {"StatisticId": statistic_id}
    while True:
        page = glue.list_data_quality_statistic_annotations(**kwargs)
        items.extend(page["Annotations"])
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _statistics(glue, profile_id: str) -> list:
    items = []
    kwargs = {"ProfileId": profile_id}
    while True:
        page = glue.list_data_quality_statistics(**kwargs)
        items.extend(page["Statistics"])
        if not page.get("NextToken"):
            return items
        kwargs["NextToken"] = page["NextToken"]


def _annotation_value(glue, statistic_id: str, profile_id: str):
    for item in _annotations(glue, statistic_id):
        if item.get("ProfileId") == profile_id and item.get("StatisticId") == statistic_id:
            return item.get("InclusionAnnotation", {}).get("Value")
    return None


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An evaluation's RowCount statistic, annotated EXCLUDE and then INCLUDE in one-entry batches,
    reads back with each value on its own profile, while an unknown profile fails in the response.
    """
    glue = ctx.client("glue")
    bucket = _bucket(ctx)
    role_arn = _service_role(ctx, bucket)
    database, table = _table(ctx, bucket)

    ruleset = ctx.unique_name("sim2real-dqann-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset=f"Rules = [ RowCount = {_ROWS} ]",
        TargetTable={"DatabaseName": database, "TableName": table},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset), "EntityNotFoundException"))

    run_id = _start_run(glue, database, table, role_arn, ruleset)
    ctx.on_cleanup(lambda: _stop_run(ctx, glue, run_id))
    assert _RUN_RE.match(run_id), f"RunId {run_id!r} does not have the dqrun- shape"

    finished = _wait_for(
        ctx,
        lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id),
        lambda r: r["Status"] in _TERMINAL,
        "the evaluation run finishing",
    )
    assert finished["Status"] == "SUCCEEDED", (
        f"evaluation run ended {finished['Status']!r}: {finished.get('ErrorString')!r}"
    )
    result_ids = finished.get("ResultIds", [])
    assert len(result_ids) == 1 and _RESULT_RE.match(result_ids[0]), (
        f"expected one dqresult- id on the run, got {result_ids!r}"
    )
    result = glue.get_data_quality_result(ResultId=result_ids[0])
    profile_id = result.get("ProfileId")
    assert profile_id and _PROFILE_RE.match(profile_id), f"result ProfileId {profile_id!r} lacks the dqprofile- shape"

    stats = _wait_for(
        ctx,
        lambda: _statistics(glue, profile_id),
        lambda s: any(x.get("StatisticName") == "RowCount" for x in s),
        "the profile listing its RowCount statistic",
    )
    row_counts = [x for x in stats if x.get("StatisticName") == "RowCount"]
    assert len(row_counts) == 1, f"expected one RowCount statistic on the profile, got {row_counts!r}"
    row_count = row_counts[0]
    statistic_id = row_count["StatisticId"]
    assert _STATISTIC_RE.match(statistic_id), f"StatisticId {statistic_id!r} lacks the st- shape"
    assert row_count["ProfileId"] == profile_id, f"statistic names profile {row_count['ProfileId']!r}"
    assert row_count["DoubleValue"] == float(_ROWS), (
        f"RowCount statistic holds {row_count['DoubleValue']!r}, expected {float(_ROWS)!r}"
    )

    excluded = glue.batch_put_data_quality_statistic_annotation(
        InclusionAnnotations=[{"ProfileId": profile_id, "StatisticId": statistic_id, "InclusionAnnotation": "EXCLUDE"}],
        ClientToken=str(uuid.uuid4()),
    )
    assert excluded["FailedInclusionAnnotations"] == [], (
        f"EXCLUDE on the run's own statistic failed: {excluded['FailedInclusionAnnotations']!r}"
    )
    seen = _wait_for(
        ctx,
        lambda: _annotation_value(glue, statistic_id, profile_id),
        lambda v: v == "EXCLUDE",
        "the EXCLUDE annotation reading back",
    )
    assert seen == "EXCLUDE", f"annotation reads {seen!r}"
    listed = [x for x in _statistics(glue, profile_id) if x["StatisticId"] == statistic_id]
    assert [x.get("InclusionAnnotation", {}).get("Value") for x in listed] == ["EXCLUDE"], (
        f"ListDataQualityStatistics does not carry EXCLUDE on the statistic: {listed!r}"
    )

    unknown_profile = "dqprofile-" + uuid.uuid4().hex
    refused = glue.batch_put_data_quality_statistic_annotation(
        InclusionAnnotations=[
            {"ProfileId": unknown_profile, "StatisticId": statistic_id, "InclusionAnnotation": "INCLUDE"}
        ],
        ClientToken=str(uuid.uuid4()),
    )
    failed = refused["FailedInclusionAnnotations"]
    assert [(f["ProfileId"], f["StatisticId"]) for f in failed] == [(unknown_profile, statistic_id)], (
        f"expected the unknown profile alone to fail, got {failed!r}"
    )
    template = "No datapoint found for statisticId <statistic> and profileId <profile>"
    masked = failed[0]["FailureReason"].replace(statistic_id, "<statistic>").replace(unknown_profile, "<profile>")
    assert masked == template, f"expected FailureReason of the form {template!r}, got {masked!r} (ids masked)"
    after_refusal = _annotation_value(glue, statistic_id, profile_id)
    assert after_refusal == "EXCLUDE", f"the refused entry changed the real profile's annotation to {after_refusal!r}"

    included = glue.batch_put_data_quality_statistic_annotation(
        InclusionAnnotations=[{"ProfileId": profile_id, "StatisticId": statistic_id, "InclusionAnnotation": "INCLUDE"}],
        ClientToken=str(uuid.uuid4()),
    )
    assert included["FailedInclusionAnnotations"] == [], (
        f"INCLUDE on the run's own statistic failed: {included['FailedInclusionAnnotations']!r}"
    )
    restored = _wait_for(
        ctx,
        lambda: _annotation_value(glue, statistic_id, profile_id),
        lambda v: v == "INCLUDE",
        "the INCLUDE annotation replacing EXCLUDE",
    )
    assert restored == "INCLUDE", f"annotation reads {restored!r}"
    relisted = [x for x in _statistics(glue, profile_id) if x["StatisticId"] == statistic_id]
    assert [x.get("InclusionAnnotation", {}).get("Value") for x in relisted] == ["INCLUDE"], (
        f"ListDataQualityStatistics does not carry INCLUDE on the statistic: {relisted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
