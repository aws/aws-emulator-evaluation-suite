"""data-quality-model-read-rejects-malformed-and-unissued-profile."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-model-read-rejects-malformed-and-unissued-profile"
GROUP = "data-quality"
SERVICES = ["glue"]

_ROWS = 3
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
    name = ctx.unique_name("sim2real-dqnomodel-role-")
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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetDataQualityModel reads the model of a run's real RowCount statistic, and refuses the same
    statistic under a ProfileId of the wrong form or under a well-formed profile no run issued.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-dqnomodel-").lower()
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _glue_role(ctx, iam, bucket)

    database = ctx.unique_name("sim2real_dqnomodel_db_").replace("-", "_")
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

    ruleset = ctx.unique_name("sim2real-dqnomodel-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset="Rules = [ RowCount > 0 ]",
        TargetTable={"DatabaseName": database, "TableName": table}, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset),
                             "EntityNotFoundException"))

    _write_rows(s3, bucket, _ROWS)
    run_id = _start_run(glue, {"GlueTable": {"DatabaseName": database, "TableName": table}},
                        role_arn, ruleset)
    finished = _poll(lambda: glue.get_data_quality_ruleset_evaluation_run(RunId=run_id),
                     lambda r: r["Status"] in _RUN_TERMINAL, _budget_s(ctx, 600.0),
                     "the evaluation run reaching a terminal status")
    assert finished["Status"] == "SUCCEEDED", (
        f"evaluation run ended {finished['Status']!r}: {finished.get('ErrorString')!r}"
    )
    profile_id = glue.get_data_quality_result(ResultId=finished["ResultIds"][0])["ProfileId"]
    assert profile_id.startswith("dqprofile-"), f"result ProfileId has shape {profile_id[:12]!r}"

    # positive control: the profile and its RowCount statistic are real and readable
    stats = glue.list_data_quality_statistics(ProfileId=profile_id)["Statistics"]
    row_count = [s for s in stats if s["StatisticName"] == "RowCount"]
    assert len(row_count) == 1 and row_count[0]["DoubleValue"] == float(_ROWS), (
        f"expected one RowCount statistic of {_ROWS}, got "
        f"{[(s['StatisticName'], s.get('DoubleValue')) for s in stats]!r}"
    )
    statistic_id = row_count[0]["StatisticId"]
    assert statistic_id.startswith("st-"), f"StatisticId has shape {statistic_id[:6]!r}"

    # positive control: the statistic's model is readable under the profile the run issued
    model = _poll(lambda: glue.get_data_quality_model(ProfileId=profile_id, StatisticId=statistic_id),
                  lambda r: r["Status"] in _MODEL_TERMINAL, _budget_s(ctx, 300.0),
                  "the RowCount model reaching a terminal training status")
    assert model["Status"] == "SUCCEEDED", (
        f"model training ended {model['Status']!r}: {model.get('FailureReason')!r}"
    )

    malformed = _refusal(lambda: glue.get_data_quality_model(
        ProfileId=statistic_id, StatisticId=statistic_id))
    assert malformed == ("InvalidInputException",
                         "Invalid profileId format. Valid identifiers begin with dqprofile-"), (
        f"a statistic id passed as ProfileId gave {malformed!r}"
    )
    unissued_profile = "dqprofile-" + "0" * (len(profile_id) - len("dqprofile-"))
    code, message = _refusal(lambda: glue.get_data_quality_model(
        ProfileId=unissued_profile, StatisticId=statistic_id))
    assert code == "EntityNotFoundException", (
        f"a well-formed ProfileId no run issued gave {(code, message)!r}"
    )
    assert message.startswith("No data profile found with profileId "), (
        f"a well-formed ProfileId no run issued gave message {message!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
