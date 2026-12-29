"""recommendation-read-of-an-evaluation-run-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "recommendation-read-of-an-evaluation-run-id-rejected"
GROUP = "data-quality"
SERVICES = ["glue"]

_DONE = ("STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT", "ERROR")
_CSV = b"10,north\n20,south\n30,east\n"


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; a refusal other than the resource's not-found codes is raised."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(10.0, min(cap_s, left - 40.0))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    try:
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
            iam.delete_role_policy(RoleName=role, PolicyName=name)
        for pol in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=role, PolicyArn=pol["PolicyArn"])
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _settle(ctx, read, what: str) -> str:
    """Poll ``read()`` until it reports a finished status, and return that status."""
    deadline = time.monotonic() + _budget(ctx, 600.0)
    while True:
        status = read()
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {status!r} when the wait ran out")
        time.sleep(2)


def _retry_new_role(start):
    """Call ``start``; a role IAM has not yet propagated to Glue is retried, bounded."""
    pause = 2.0
    for attempt in range(1, 9):
        try:
            return start()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidInputException", "AccessDeniedException") or attempt == 8:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("the run never started")


def _table_on_s3(ctx, prefix: str):
    """A bucket of CSV rows, a Glue table over it and a role Glue assumes to read it."""
    glue, s3, iam = ctx.client("glue"), ctx.client("s3"), ctx.client("iam")
    bucket = ctx.unique_name(prefix).lower()
    where = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}} if ctx.region != "us-east-1" else {}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="data/part-0.csv", Body=_CSV)

    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r))
    iam.attach_role_policy(RoleName=role,
                           PolicyArn="arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole")
    iam.put_role_policy(RoleName=role, PolicyName="read-table-data", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}))

    database = ctx.unique_name(prefix.replace("-", "_"))
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "reading", "Type": "int"}, {"Name": "zone", "Type": "string"}],
            "Location": f"s3://{bucket}/data/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda d=database, t=table: glue.delete_table(DatabaseName=d, Name=t),
                             "EntityNotFoundException"))
    return database, table, role_arn


def _evaluation_status(glue, run_id: str) -> str:
    return glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"]


def _stop_evaluation(ctx, glue, run_id: str) -> None:
    """Cancel the evaluation run if it is still going, then wait for it to finish."""
    if _evaluation_status(glue, run_id) not in _DONE:
        glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    _settle(ctx, lambda: _evaluation_status(glue, run_id), "evaluation run")


def _evaluation_run(ctx, glue, database: str, table: str, role_arn: str) -> str:
    """A ruleset on the table and an evaluation run of it, stopped and settled at cleanup."""
    ruleset = ctx.unique_name("sim2real-dqx-")
    glue.create_data_quality_ruleset(
        Name=ruleset, Ruleset="Rules = [ RowCount > 0 ]",
        TargetTable={"DatabaseName": database, "TableName": table}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda r=ruleset: glue.delete_data_quality_ruleset(Name=r),
                             "EntityNotFoundException"))
    run_id = _retry_new_role(lambda: glue.start_data_quality_ruleset_evaluation_run(
        DataSource={"GlueTable": {"DatabaseName": database, "TableName": table}},
        Role=role_arn, NumberOfWorkers=2, Timeout=20, RulesetNames=[ruleset])["RunId"])
    ctx.on_cleanup(lambda r=run_id: _stop_evaluation(ctx, glue, r))
    assert re.fullmatch(r"dqrun-[0-9a-f]{40}", run_id), f"evaluation RunId {run_id!r} is not dqrun- and 40 hex"
    return run_id


def _recommendation_ids(glue, database: str, table: str) -> set:
    """Every recommendation run id Glue lists for this table."""
    found, token = set(), None
    flt = {"DataSource": {"GlueTable": {"DatabaseName": database, "TableName": table}}}
    while True:
        page = glue.list_data_quality_rule_recommendation_runs(
            Filter=flt, **({"NextToken": token} if token else {}))
        found |= {r["RunId"] for r in page["Runs"]}
        token = page.get("NextToken")
        if not token:
            return found


def _evaluation_ids(glue, database: str, table: str) -> set:
    """Every ruleset evaluation run id Glue lists for this table."""
    found, token = set(), None
    flt = {"DataSource": {"GlueTable": {"DatabaseName": database, "TableName": table}}}
    while True:
        page = glue.list_data_quality_ruleset_evaluation_runs(
            Filter=flt, **({"NextToken": token} if token else {}))
        found |= {r["RunId"] for r in page["Runs"]}
        token = page.get("NextToken")
        if not token:
            return found


def _listed_until(ctx, listing, run_id: str) -> set:
    """Poll ``listing()`` until it holds ``run_id``, since a listing may trail the start."""
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        found = listing()
        if run_id in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"run never listed for its table; listing held {sorted(found)!r}")
        time.sleep(2)

def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refusal ``call`` gets; a success raises with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """GetDataQualityRuleRecommendationRun refuses the id of a live ruleset evaluation run as not
    found, while the evaluation read serves it and no recommendation run is listed for its table.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_GetDataQualityRuleRecommendationRun.html
    """
    glue = ctx.client("glue")
    database, table, role_arn = _table_on_s3(ctx, "sim2real-dqread-")
    run_id = _evaluation_run(ctx, glue, database, table, role_arn)

    seen = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
    assert seen["RunId"] == run_id, f"evaluation read answered RunId {seen['RunId']!r}"
    assert seen["DataSource"]["GlueTable"]["TableName"] == table, (
        f"evaluation run reads table {seen['DataSource']['GlueTable']!r}, expected {table!r}")

    got = _refusal(lambda: glue.get_data_quality_rule_recommendation_run(RunId=run_id))
    want = ("EntityNotFoundException",
            f"Cannot find Data Quality Run in account {ctx.account} with id {run_id}")
    assert got == want, f"recommendation read of an evaluation run id gave {got!r}, expected {want!r}"

    evaluations = _listed_until(ctx, lambda: _evaluation_ids(glue, database, table), run_id)
    assert evaluations == {run_id}, f"evaluation runs listed for the table: {sorted(evaluations)!r}"

    for read in ("first", "second"):
        listed = _recommendation_ids(glue, database, table)
        assert listed == set(), (
            f"{read} read listed recommendation runs for a table that never had one: {sorted(listed)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
