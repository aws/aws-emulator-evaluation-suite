"""statistic-annotation-exclude-then-include-listed-for-own-profile."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "statistic-annotation-exclude-then-include-listed-for-own-profile"
GROUP = "data-quality"
SERVICES = ["glue"]

_ROWS = [("1", "alpha"), ("2", "beta"), ("3", "gamma")]
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT")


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


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _evaluator_role(ctx, iam, bucket: str) -> str:
    """A role Glue assumes to read the check's own bucket during the evaluation."""
    name = ctx.unique_name("sim2real-dqnote-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-own-bucket", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-own-bucket"), "NoSuchEntity")
    )
    return arn


def _pages(call, key: str, **params) -> list:
    """Every item under ``key`` across a NextToken-paginated listing."""
    items, token = [], None
    while True:
        page = call(**params, **({"NextToken": token} if token else {}))
        items.extend(page[key])
        token = page.get("NextToken")
        if not token:
            return items


def _stop_if_running(glue, run_id: str) -> None:
    status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
    if status in _TERMINAL:
        return
    glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    deadline = time.monotonic() + 45.0
    while glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"] not in _TERMINAL:
        if time.monotonic() > deadline:
            raise AssertionError("evaluation run did not stop within 45s of its cancel")
        time.sleep(2.0)


def _annotations_until(ctx, glue, profile: str, statistic: str, value: str) -> list:
    """The statistic's annotations on ``profile``, re-read until one carries ``value`` or the time runs out."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, min(120.0, (left or 120.0) - 60.0))
    while True:
        # The operation takes one identifier; the statistic's annotations are narrowed to the profile here.
        listed = _pages(glue.list_data_quality_statistic_annotations, "Annotations", StatisticId=statistic)
        notes = [n for n in listed if n.get("ProfileId") == profile]
        if any(n.get("InclusionAnnotation", {}).get("Value") == value for n in notes):
            return notes
        if time.monotonic() > deadline:
            return notes
        time.sleep(1.0)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An inclusion annotation put on a statistic of the check's own evaluation is listed by
    ListDataQualityStatisticAnnotations for that profile and statistic, and a later annotation replaces it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-data-quality-api.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    suffix = uuid.uuid4().hex[:10]

    bucket = ctx.unique_name("sim2real-dqnote-").lower()[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    body = "id,label\n" + "".join(f"{i},{label}\n" for i, label in _ROWS)
    s3.put_object(Bucket=bucket, Key="rows/data.csv", Body=body.encode())

    role_arn = _evaluator_role(ctx, iam, bucket)

    database = f"sim2real_dqnote_{suffix}"
    table = "rows"
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "string"}, {"Name": "label", "Type": "string"}],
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

    ruleset = f"sim2real-dqnote-{suffix}"
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset='Rules = [ RowCount = 3, IsComplete "id" ]',
        TargetTable={"DatabaseName": database, "TableName": table},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset), "EntityNotFoundException"))

    # fixed-wait: a new role's trust policy has no readable propagation state before Glue assumes it.
    time.sleep(10)
    run_id = glue.start_data_quality_ruleset_evaluation_run(
        DataSource={"GlueTable": {"DatabaseName": database, "TableName": table}},
        Role=role_arn,
        NumberOfWorkers=2,
        Timeout=15,
        RulesetNames=[ruleset],
        ClientToken=str(uuid.uuid4()),
    )["RunId"]
    ctx.on_cleanup(_teardown(lambda: _stop_if_running(glue, run_id), "EntityNotFoundException"))

    left = ctx.time_left()
    deadline = time.monotonic() + max(120.0, (left or 900.0) - 90.0)
    while True:
        evaluation = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
        if evaluation["Status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation run still {evaluation['Status']!r} when the wait ran out")
        time.sleep(2.0)
    assert evaluation["Status"] == "SUCCEEDED", (
        f"evaluation run ended {evaluation['Status']!r}: {evaluation.get('ErrorString')!r}"
    )
    result_ids = evaluation.get("ResultIds", [])
    assert len(result_ids) == 1, f"one ruleset evaluated, but the run lists {len(result_ids)} result ids"

    result = glue.get_data_quality_result(ResultId=result_ids[0])
    profile = result.get("ProfileId")
    assert isinstance(profile, str) and profile, f"the result carries no ProfileId: {sorted(result)!r}"

    statistics = _pages(glue.list_data_quality_statistics, "Statistics", ProfileId=profile)
    assert statistics, "ListDataQualityStatistics returned no statistic for the evaluated profile"
    foreign = sorted({s.get("ProfileId") for s in statistics} - {profile})
    assert not foreign, f"a profile-filtered listing returned statistics of {len(foreign)} other profile(s)"

    row_counts = [s for s in statistics if s.get("StatisticName") == "RowCount"]
    assert len(row_counts) == 1, (
        f"expected one RowCount statistic, got names {sorted(s.get('StatisticName') for s in statistics)!r}"
    )
    statistic = row_counts[0]["StatisticId"]

    for value in ("EXCLUDE", "INCLUDE"):
        put = glue.batch_put_data_quality_statistic_annotation(
            InclusionAnnotations=[{"ProfileId": profile, "StatisticId": statistic, "InclusionAnnotation": value}],
            ClientToken=str(uuid.uuid4()),
        )
        assert put.get("FailedInclusionAnnotations", []) == [], (
            f"annotating the statistic {value} failed: {put['FailedInclusionAnnotations']!r}"
        )
        notes = _annotations_until(ctx, glue, profile, statistic, value)
        assert len(notes) == 1, f"after annotating {value} the statistic lists {len(notes)} annotations"
        note = notes[0]
        assert (note.get("ProfileId"), note.get("StatisticId")) == (profile, statistic), (
            "the annotation names another profile or statistic than the one annotated"
        )
        assert note["InclusionAnnotation"]["Value"] == value, (
            f"the annotation reads {note['InclusionAnnotation']['Value']!r}, expected {value!r}"
        )
        listed = [
            s for s in _pages(glue.list_data_quality_statistics, "Statistics", StatisticId=statistic)
            if s.get("ProfileId") == profile
        ]
        assert len(listed) == 1 and listed[0].get("InclusionAnnotation", {}).get("Value") == value, (
            f"ListDataQualityStatistics shows the annotation as "
            f"{[s.get('InclusionAnnotation') for s in listed]!r}, expected {value!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
