"""statistic-annotation-batch-across-two-statistics-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "statistic-annotation-batch-across-two-statistics-rejected"
GROUP = "data-quality"
SERVICES = ["glue"]

_CSV = "7,red\n8,green\n9,blue\n"
_DONE = {"SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT"}
_SHAPES = {
    "run": re.compile(r"^dqrun-[0-9a-f]+$"),
    "result": re.compile(r"^dqresult-[0-9a-f]+$"),
    "profile": re.compile(r"^dqprofile-[0-9a-f]+$"),
    "statistic": re.compile(r"^st-[0-9a-f]+$"),
}


def _gone_ok(action, *codes: str):
    """Wrap a delete so that only the listed not-found codes are swallowed."""

    def call() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _poll(ctx, read, until, label: str, *, floor_s: float = 30.0):
    """Re-read until ``until(value)`` holds, bounded by the check's remaining time."""
    remaining = ctx.time_left()
    cap = 600.0 if remaining is None else min(600.0, remaining - 60.0)
    deadline = time.monotonic() + max(floor_s, cap)
    pause = 2.0
    while True:
        value = read()
        if until(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out waiting for {label}; last value {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.4, 12.0)


def _paged(call, key: str, **kwargs) -> list:
    out = []
    while True:
        page = call(**kwargs)
        out.extend(page[key])
        token = page.get("NextToken")
        if not token:
            return out
        kwargs["NextToken"] = token


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the batch to be refused, but it answered {answer!r}")


def _data_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dqpair-").lower()
    if ctx.region == "us-east-1":  # us-east-1 takes no LocationConstraint
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop() -> None:
        keys = [o["Key"] for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket) for o in p.get("Contents", [])]
        for key in keys:
            s3.delete_object(Bucket=bucket, Key=key)
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_gone_ok(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="colours/data.csv", Body=_CSV.encode())
    return bucket


def _evaluator_role(ctx, bucket: str) -> str:
    """A role Glue Data Quality assumes to read the table's objects."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dqpair-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(assume), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(_gone_ok(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn), "NoSuchEntity"))
    objects = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="colours-read", PolicyDocument=json.dumps(objects))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName="colours-read"), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _evaluate(ctx, glue, database: str, table: str, role_arn: str, ruleset: str) -> str:
    """Start one evaluation run, retrying only while the new role is not yet assumable."""
    for attempt in range(6):
        try:
            run_id = glue.start_data_quality_ruleset_evaluation_run(
                DataSource={"GlueTable": {"DatabaseName": database, "TableName": table}},
                Role=role_arn,
                RulesetNames=[ruleset],
                NumberOfWorkers=2,
                Timeout=30,
            )["RunId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 5:
                raise
            time.sleep(2 * (attempt + 1))

    def settle() -> None:
        if glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"] not in _DONE:
            glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
        _poll(
            ctx,
            lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"],
            lambda s: s in _DONE,
            "the evaluation run to stop",
            floor_s=120.0,
        )

    ctx.on_cleanup(settle)
    return run_id


def _annotation_of(glue, statistic_id: str, profile_id: str):
    for item in _paged(glue.list_data_quality_statistic_annotations, "Annotations", StatisticId=statistic_id):
        if item.get("ProfileId") == profile_id:
            return item.get("InclusionAnnotation", {}).get("Value")
    return None


def _exclude(profile_id: str, *statistic_ids: str) -> list:
    return [{"ProfileId": profile_id, "StatisticId": s, "InclusionAnnotation": "EXCLUDE"} for s in statistic_ids]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "depends:aws-managed-policy:AWSGlueServiceRole",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A statistic annotation batch naming two statistics of one evaluation's profile is refused whole
    and annotates neither, while the same entries sent one statistic per batch both read back EXCLUDE.
    """
    glue = ctx.client("glue")
    bucket = _data_bucket(ctx)
    role_arn = _evaluator_role(ctx, bucket)

    database = ctx.unique_name("sim2real_dqpair_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "colours"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {
                "Columns": [{"Name": "code", "Type": "int"}, {"Name": "colour", "Type": "string"}],
                "Location": f"s3://{bucket}/colours/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"))

    ruleset = ctx.unique_name("sim2real-dqpair-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset='Rules = [ RowCount > 0, Completeness "colour" > 0.5 ]',
        TargetTable={"DatabaseName": database, "TableName": table},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_data_quality_ruleset(Name=ruleset), "EntityNotFoundException"))

    run_id = _evaluate(ctx, glue, database, table, role_arn, ruleset)
    assert _SHAPES["run"].match(run_id), f"RunId {run_id!r} is not dqrun-<hex>"
    final = _poll(
        ctx,
        lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id),
        lambda r: r["Status"] in _DONE,
        "the evaluation run to finish",
    )
    assert final["Status"] == "SUCCEEDED", f"evaluation ended {final['Status']!r} ({final.get('ErrorString')!r})"
    results = final.get("ResultIds", [])
    assert len(results) == 1 and _SHAPES["result"].match(results[0]), f"run lists result ids {results!r}"
    profile_id = glue.get_data_quality_result(ResultId=results[0]).get("ProfileId")
    assert profile_id and _SHAPES["profile"].match(profile_id), f"result carries ProfileId {profile_id!r}"

    wanted = ("RowCount", "Completeness")
    statistics = _poll(
        ctx,
        lambda: _paged(glue.list_data_quality_statistics, "Statistics", ProfileId=profile_id),
        lambda items: all(any(s.get("StatisticName") == n for s in items) for n in wanted),
        "the profile to list its RowCount and Completeness statistics",
    )
    by_name = {}
    for stat in statistics:
        if stat.get("StatisticName") in wanted:
            by_name.setdefault(stat["StatisticName"], []).append(stat)
    assert {n: len(v) for n, v in by_name.items()} == {"RowCount": 1, "Completeness": 1}, (
        f"profile lists statistics per name {({n: len(v) for n, v in by_name.items()})!r}"
    )
    rows_id = by_name["RowCount"][0]["StatisticId"]
    full_id = by_name["Completeness"][0]["StatisticId"]
    for sid in (rows_id, full_id):
        assert _SHAPES["statistic"].match(sid), f"StatisticId {sid!r} is not st-<hex>"
    assert rows_id != full_id, "both statistics carry one id"
    assert by_name["RowCount"][0]["DoubleValue"] == 3.0, (
        f"RowCount over three rows reads {by_name['RowCount'][0]['DoubleValue']!r}"
    )
    before = _annotation_of(glue, rows_id, profile_id)
    assert before != "EXCLUDE", f"a fresh RowCount statistic already reads {before!r}"

    got = _refused(
        lambda: glue.batch_put_data_quality_statistic_annotation(
            InclusionAnnotations=_exclude(profile_id, rows_id, full_id), ClientToken=str(uuid.uuid4())
        )
    )
    want = (
        "InvalidInputException",
        "Operation requires a sinlge statisticId across all datapoints. 2 statisticIds provided",
    )
    assert got == want, f"a batch over two statistics answered {got!r}, expected {want!r}"

    alone = glue.batch_put_data_quality_statistic_annotation(
        InclusionAnnotations=_exclude(profile_id, full_id), ClientToken=str(uuid.uuid4())
    )
    assert alone["FailedInclusionAnnotations"] == [], (
        f"the Completeness entry alone failed: {alone['FailedInclusionAnnotations']!r}"
    )
    control = _poll(
        ctx,
        lambda: _annotation_of(glue, full_id, profile_id),
        lambda v: v == "EXCLUDE",
        "the Completeness entry sent alone to read back EXCLUDE",
    )
    assert control == "EXCLUDE", f"the Completeness annotation reads {control!r}"
    untouched = _annotation_of(glue, rows_id, profile_id)
    assert untouched == before, (
        f"the refused batch changed the RowCount annotation from {before!r} to {untouched!r}"
    )

    second = glue.batch_put_data_quality_statistic_annotation(
        InclusionAnnotations=_exclude(profile_id, rows_id), ClientToken=str(uuid.uuid4())
    )
    assert second["FailedInclusionAnnotations"] == [], (
        f"the RowCount entry alone failed: {second['FailedInclusionAnnotations']!r}"
    )
    on_profile = _poll(
        ctx,
        lambda: {
            s["StatisticId"]: s.get("InclusionAnnotation", {}).get("Value")
            for s in _paged(glue.list_data_quality_statistics, "Statistics", ProfileId=profile_id)
        },
        lambda m: m.get(rows_id) == "EXCLUDE" and m.get(full_id) == "EXCLUDE",
        "the profile to list both statistics as EXCLUDE",
    )
    assert (on_profile[rows_id], on_profile[full_id]) == ("EXCLUDE", "EXCLUDE"), (
        f"the profile lists RowCount {on_profile[rows_id]!r} and Completeness {on_profile[full_id]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
