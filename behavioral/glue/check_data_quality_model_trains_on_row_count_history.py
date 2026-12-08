"""data-quality-model-trains-on-row-count-history."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-model-trains-on-row-count-history"
GROUP = "data-quality"
SERVICES = ["glue"]

_ROW_COUNTS = (4, 5, 6, 7)
_RUN_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT")
_MODEL_TERMINAL = ("SUCCEEDED", "FAILED")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's limit: cap_s, held under the runner's remaining time so the wait fails first."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done`` holds, backing off from 2 s to 20 s; raise naming the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _write_rows(s3, bucket: str, count: int) -> None:
    body = "".join(f"{i},item{i}\n" for i in range(1, count + 1))
    s3.put_object(Bucket=bucket, Key="rows/part.csv", Body=body.encode())


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _glue_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-dqmodel-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
    iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=managed),
                             "NoSuchEntity"))
    read_rows = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                       "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-rows", PolicyDocument=json.dumps(read_rows))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-rows"),
                             "NoSuchEntity"))
    return arn


def _start_run(glue, source: dict, role_arn: str, ruleset: str) -> str:
    """Start one evaluation run, retrying while the new role is not yet assumable (IAM propagation)."""
    pause = 2.0
    for attempt in range(8):
        try:
            return glue.start_data_quality_ruleset_evaluation_run(
                DataSource=source, Role=role_arn, RulesetNames=[ruleset],
                NumberOfWorkers=2, Timeout=15,
            )["RunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDeniedException", "InvalidInputException") \
                    or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """After four evaluation runs record a RowCount anomaly statistic, its model reports SUCCEEDED
    training and the last profile's predictions carry the exact row count of every run, bounds ordered.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-dqmodel-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _glue_role(ctx, iam, bucket)

    database = ctx.unique_name("sim2real_dqmodel_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "rows"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"}],
            "Location": f"s3://{bucket}/rows/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                             "EntityNotFoundException"))

    ruleset = ctx.unique_name("sim2real-dqmodel-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset='Rules = [ RowCount > 0, DetectAnomalies "RowCount" ]',
        TargetTable={"DatabaseName": database, "TableName": table},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset),
                             "EntityNotFoundException"))

    source = {"GlueTable": {"DatabaseName": database, "TableName": table}}
    profile_id = None
    for count in _ROW_COUNTS:
        _write_rows(s3, bucket, count)
        run_id = _start_run(glue, source, role_arn, ruleset)
        finished = _poll(lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id),
                         lambda r: r["Status"] in _RUN_TERMINAL, _budget_s(ctx, 600.0),
                         f"evaluation run over {count} rows reaching a terminal status")
        assert finished["Status"] == "SUCCEEDED", (
            f"evaluation run over {count} rows ended {finished['Status']!r}: "
            f"{finished.get('ErrorString')!r}"
        )
        result = glue.get_data_quality_result(ResultId=finished["ResultIds"][0])
        profile_id = result["ProfileId"]
        assert profile_id.startswith("dqprofile-"), f"result ProfileId has shape {profile_id[:12]!r}"

    stats, token = [], None
    for _ in range(20):
        page = glue.list_data_quality_statistics(
            ProfileId=profile_id, **({"NextToken": token} if token else {}))
        stats.extend(page["Statistics"])
        token = page.get("NextToken")
        if not token:
            break
    row_count_stats = [s for s in stats if s["StatisticName"] == "RowCount"]
    assert len(row_count_stats) == 1, (
        f"expected one RowCount statistic in the last run's profile, got "
        f"{[(s['StatisticName'], s.get('DoubleValue')) for s in stats]!r}"
    )
    statistic = row_count_stats[0]
    assert statistic["DoubleValue"] == float(_ROW_COUNTS[-1]), (
        f"the last run's RowCount statistic is {statistic['DoubleValue']!r}, wrote {_ROW_COUNTS[-1]}"
    )
    statistic_id = statistic["StatisticId"]
    assert statistic_id.startswith("st-"), f"StatisticId has shape {statistic_id[:6]!r}"

    # predictions for the last profile appear once the model trained on that run has finished
    predictions = _poll(
        lambda: glue.get_data_quality_model_result(StatisticId=statistic_id, ProfileId=profile_id),
        lambda r: len(r["Model"]) > 0, _budget_s(ctx, 600.0),
        "prediction points for the last run's profile")
    points = predictions["Model"]
    model = _poll(lambda: glue.get_data_quality_model(ProfileId=profile_id, StatisticId=statistic_id),
                  lambda r: r["Status"] in _MODEL_TERMINAL, _budget_s(ctx, 120.0),
                  "the RowCount model reaching a terminal training status")
    assert model["Status"] == "SUCCEEDED", (
        f"model training ended {model['Status']!r}: {model.get('FailureReason')!r}"
    )
    assert "FailureReason" not in model, f"a SUCCEEDED model carries FailureReason {model['FailureReason']!r}"
    for key in ("StartedOn", "CompletedOn"):
        assert isinstance(model.get(key), datetime.datetime), (
            f"a SUCCEEDED model's {key} is {model.get(key)!r}, not a timestamp"
        )
    assert model["StartedOn"] <= model["CompletedOn"], (
        f"training StartedOn {model['StartedOn']!r} is after CompletedOn {model['CompletedOn']!r}"
    )
    for p in points:
        assert isinstance(p.get("Date"), datetime.datetime), f"prediction point without a Date: {p!r}"
    actual = sorted(p["ActualValue"] for p in points if "ActualValue" in p)
    assert actual == [float(c) for c in _ROW_COUNTS], (
        f"model ActualValue points {actual!r} are not the row counts the runs saw {_ROW_COUNTS!r}"
    )
    bounded = [p for p in points if "LowerBound" in p and "UpperBound" in p]
    assert bounded, f"no prediction point carries both LowerBound and UpperBound: {points!r}"
    for p in bounded:
        assert p["LowerBound"] <= p["UpperBound"], f"prediction bounds out of order: {p!r}"

    # the legal neighbour of the read: the same profile with an id that is not a statistic id
    code, message = _refusal(lambda: glue.get_data_quality_model_result(
        StatisticId=profile_id, ProfileId=profile_id))
    assert (code, message) == ("InvalidInputException",
                               "Invalid statisticId format. Valid identifiers begin with st-"), (
        f"a profile id passed as StatisticId gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
