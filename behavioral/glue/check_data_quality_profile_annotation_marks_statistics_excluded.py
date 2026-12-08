"""data-quality-profile-annotation-marks-statistics-excluded."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-profile-annotation-marks-statistics-excluded"
GROUP = "data-quality"
SERVICES = ["glue"]

_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
_ROWS = ["1,red", "2,blue", "3,red", "4,green"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_left(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 30.0))


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-dqprof-")
    kwargs = {"Bucket": bucket}
    # us-east-1 is S3's default Region, where CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_role(ctx, iam, glue, bucket: str, runs: list) -> str:
    name = ctx.unique_name("sim2real-dqprof-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, glue, n, runs))
    iam.attach_role_policy(RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole")
    reads = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="table-data-read", PolicyDocument=json.dumps(reads))
    return arn


def _drop_role(iam, glue, name: str, runs: list) -> None:
    """Delete the role only once every run that used it has reached a terminal status."""
    for run_id in runs:
        status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
        if status not in _TERMINAL:
            raise AssertionError(f"role {name} kept: evaluation run still {status!r}")
    try:
        for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
        for att in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=att["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _stop_run(ctx, glue, run_id: str) -> None:
    """Cancel a run still in flight and wait until it reports a terminal status."""
    status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
    if status in _TERMINAL:
        return
    glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    deadline = time.monotonic() + _wait_left(ctx, 20.0, 300.0)
    while True:
        status = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]
        if status in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation run still {status!r} after cancel")
        time.sleep(2)


def _start_run(glue, database: str, table: str, role_arn: str, ruleset: str) -> str:
    """Start the run, retrying while the new role is not yet usable by the service."""
    delay = 2.0
    for attempt in range(8):
        try:
            return glue.start_data_quality_ruleset_evaluation_run(
                DataSource={"GlueTable": {"DatabaseName": database, "TableName": table}},
                Role=role_arn,
                NumberOfWorkers=2,
                Timeout=15,
                RulesetNames=[ruleset],
            )["RunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _profile_statistics(glue, profile_id: str) -> list:
    stats, token = [], None
    while True:
        kwargs = {"ProfileId": profile_id}
        if token:
            kwargs["NextToken"] = token
        page = glue.list_data_quality_statistics(**kwargs)
        stats.extend(page.get("Statistics", []))
        token = page.get("NextToken")
        if not token:
            return stats


def _annotations_converge(glue, profile_id: str, want: str, budget_s: float) -> list:
    """Poll the profile's statistics until every one carries the ``want`` annotation."""
    deadline = time.monotonic() + budget_s
    while True:
        stats = _profile_statistics(glue, profile_id)
        values = [s.get("InclusionAnnotation", {}).get("Value") for s in stats]
        if stats and all(v == want for v in values):
            return stats
        if time.monotonic() > deadline:
            raise AssertionError(f"profile statistics annotations are {values!r}, expected all {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api", "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """Annotating a run's data profile EXCLUDE marks every statistic of that profile excluded,
    and a later INCLUDE annotation marks them all included again.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_PutDataQualityProfileAnnotation.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    runs: list = []

    bucket = _make_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=("\n".join(_ROWS) + "\n").encode())
    role_arn = _make_role(ctx, iam, glue, bucket, runs)

    database = ctx.unique_name("sim2real_dqprof_db_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    table = ctx.unique_name("sim2real_dqprof_tbl_")
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {
                "Columns": [{"Name": "id", "Type": "int"}, {"Name": "colour", "Type": "string"}],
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
    ctx.on_cleanup(_teardown(lambda d=database, t=table: glue.delete_table(DatabaseName=d, Name=t),
                             "EntityNotFoundException"))

    ruleset = ctx.unique_name("sim2real-dqprof-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset=f'Rules = [ RowCount = {len(_ROWS)}, Completeness "colour" > 0.5 ]',
        TargetTable={"DatabaseName": database, "TableName": table},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda r=ruleset: glue.delete_data_quality_ruleset(Name=r), "EntityNotFoundException"))

    run_id = _start_run(glue, database, table, role_arn, ruleset)
    runs.append(run_id)
    ctx.on_cleanup(lambda r=run_id: _stop_run(ctx, glue, r))

    deadline = time.monotonic() + _wait_left(ctx, 60.0, 720.0)
    while True:
        got = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
        if got["Status"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation run still {got['Status']!r} at the deadline")
        time.sleep(2)
    assert got["Status"] == "SUCCEEDED", f"evaluation run ended {got['Status']!r}: {got.get('ErrorString')!r}"
    result_ids = got.get("ResultIds", [])
    assert len(result_ids) == 1, f"expected one result id, got {result_ids!r}"

    result = glue.get_data_quality_result(ResultId=result_ids[0])
    profile_id = result.get("ProfileId")
    assert isinstance(profile_id, str) and profile_id.startswith("dqprofile-"), (
        f"result carries ProfileId {profile_id!r}, expected a dqprofile- id"
    )

    before = _profile_statistics(glue, profile_id)
    assert before, f"profile {profile_id!r} lists no statistics after a successful run"
    assert all(s.get("ProfileId") == profile_id for s in before), (
        f"statistics listed for the profile name other profiles: {[s.get('ProfileId') for s in before]!r}"
    )
    row_counts = [s.get("DoubleValue") for s in before if s.get("StatisticName") == "RowCount"]
    assert row_counts == [float(len(_ROWS))], f"RowCount statistics are {row_counts!r}, expected [{len(_ROWS)}.0]"

    put = glue.put_data_quality_profile_annotation(ProfileId=profile_id, InclusionAnnotation="EXCLUDE")
    put.pop("ResponseMetadata", None)
    assert put == {}, f"PutDataQualityProfileAnnotation returned members {put!r}, expected none"
    excluded = _annotations_converge(glue, profile_id, "EXCLUDE", _wait_left(ctx, 20.0, 120.0))
    assert {s["StatisticId"] for s in excluded} == {s["StatisticId"] for s in before}, (
        "the annotated profile lists a different set of statistics than before the annotation"
    )

    glue.put_data_quality_profile_annotation(ProfileId=profile_id, InclusionAnnotation="INCLUDE")
    included = _annotations_converge(glue, profile_id, "INCLUDE", _wait_left(ctx, 20.0, 120.0))
    assert len(included) == len(before), f"{len(included)} statistics after INCLUDE, expected {len(before)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
