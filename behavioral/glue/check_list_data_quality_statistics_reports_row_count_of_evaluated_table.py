"""list-data-quality-statistics-reports-row-count-of-evaluated-table."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-data-quality-statistics-reports-row-count-of-evaluated-table"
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
    name = ctx.unique_name("sim2real-dqstat-")[:64]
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
    """After an evaluation of a three-row table, ListDataQualityStatistics for the result's profile lists
    a RowCount statistic of 3 tied to that profile and run, and a lookup by its StatisticId returns it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-data-quality-api.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    suffix = uuid.uuid4().hex[:10]

    bucket = ctx.unique_name("sim2real-dqstat-").lower()[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    body = "id,label\n" + "".join(f"{i},{label}\n" for i, label in _ROWS)
    s3.put_object(Bucket=bucket, Key="rows/data.csv", Body=body.encode())

    role_arn = _evaluator_role(ctx, iam, bucket)

    database = f"sim2real_dqstat_{suffix}"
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

    ruleset = f"sim2real-dqstat-{suffix}"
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
    row_count = row_counts[0]
    assert row_count["DoubleValue"] == float(len(_ROWS)), (
        f"RowCount statistic is {row_count['DoubleValue']!r}, expected {float(len(_ROWS))!r}"
    )
    assert row_count.get("RunIdentifier", {}).get("RunId") == run_id, (
        f"RowCount statistic names run {row_count.get('RunIdentifier')!r}, not the evaluation run"
    )

    by_id = _pages(glue.list_data_quality_statistics, "Statistics", StatisticId=row_count["StatisticId"])
    match = [s for s in by_id if s.get("ProfileId") == profile]
    assert len(match) == 1 and match[0]["DoubleValue"] == float(len(_ROWS)), (
        f"a StatisticId lookup returned {len(by_id)} statistic(s), {len(match)} of the evaluated profile"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
