"""rule-recommendation-run-with-role-not-trusting-glue-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-recommendation-run-with-role-not-trusting-glue-rejected"
GROUP = "permissions"
SERVICES = ["glue", "iam"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT"}
_READINGS = [(n, ("ok", "warn")[n % 5 == 0], 18 + n % 9) for n in range(1, 26)]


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


def _refusal_of(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _trust(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _sensor_table(ctx, glue, s3) -> tuple[str, str, str]:
    """A bucket holding a CSV and a catalog table over it; returns (bucket, database, table)."""
    bucket = ctx.unique_name("sim2real-xsvc-dqt-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)

    def clear_bucket() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(clear_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    body = "".join(f"{n},{state},{temp}\n" for n, state, temp in _READINGS)
    s3.put_object(Bucket=bucket, Key="readings/part-0.csv", Body=body.encode())

    database = ctx.unique_name("sim2real_xsvc_dqt_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "readings"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "reading_id", "Type": "int"},
                        {"Name": "state", "Type": "string"},
                        {"Name": "celsius", "Type": "int"}],
            "Location": f"s3://{bucket}/readings/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"))
    return bucket, database, table


def _runs_over(glue, source: dict) -> list[str]:
    """Every recommendation run id listed for ``source``, all pages followed."""
    ids, token = [], None
    for _ in range(20):
        kw = {"Filter": {"DataSource": source}}
        if token:
            kw["NextToken"] = token
        page = glue.list_data_quality_rule_recommendation_runs(**kw)
        ids += [r["RunId"] for r in page["Runs"]]
        token = page.get("NextToken")
        if not token:
            return ids
    raise AssertionError("ListDataQualityRuleRecommendationRuns did not stop paging")


def _stop_and_settle(ctx, glue, run_id: str) -> dict:
    """Cancel ``run_id`` unless it has ended, then poll until it reaches an ended status."""
    if glue.get_data_quality_rule_recommendation_run(RunId=run_id)["Status"] not in _ENDED:
        glue.cancel_data_quality_rule_recommendation_run(RunId=run_id)
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(30.0, min(600.0, left - 60.0)))
    while True:
        got = glue.get_data_quality_rule_recommendation_run(RunId=run_id)
        if got["Status"] in _ENDED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"recommendation run still {got['Status']!r} after its wait")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:negative-classes",
      "depends:aws-managed-policy:AWSGlueServiceRole", "plane:control")
def run(ctx) -> None:
    """StartDataQualityRuleRecommendationRun is refused when its Role does not trust Glue and starts no
    run; once the role's trust policy names glue.amazonaws.com the same request starts a run under it.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/data-quality-authorization.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket, database, table = _sensor_table(ctx, glue, s3)
    source = {"GlueTable": {"DatabaseName": database, "TableName": table}}

    role = ctx.unique_name("sim2real-xsvc-dqt-svc-")[:64]
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
                               Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form for role {role!r}"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_SERVICE_POLICY), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-readings", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-readings"), "NoSuchEntity"))

    def start():
        return glue.start_data_quality_rule_recommendation_run(
            DataSource=source, Role=role_arn, NumberOfWorkers=2, Timeout=30)

    code, message = _refusal_of(start)
    assert (code, message) == ("InvalidInputException", f"Unable to assume role for arn: {role_arn}"), (
        f"a role trusting only another service was answered {code!r} {message!r}"
    )
    assert _runs_over(glue, source) == [], "the refused request still left a recommendation run"

    iam.update_assume_role_policy(RoleName=role, PolicyDocument=_trust("glue.amazonaws.com"))
    # The new trust policy is honoured after IAM propagation; until then the refusal repeats.
    delay = 2.0
    for attempt in range(10):
        try:
            run_id = start()["RunId"]
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != (
                    code, message) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, glue, run_id))
    assert re.fullmatch(r"dqrun-[0-9a-f]{40}", run_id), f"RunId has an unexpected form: {run_id!r}"

    started = glue.get_data_quality_rule_recommendation_run(RunId=run_id)
    # Glue records the table under the caller's own catalog.
    in_catalog = {"GlueTable": {**source["GlueTable"], "CatalogId": ctx.account}}
    assert (started.get("Role"), started["DataSource"]) == (role_arn, in_catalog), (
        f"the accepted run reads its given role {started.get('Role') == role_arn}, "
        f"DataSource {started['DataSource']!r}"
    )
    assert _runs_over(glue, source) == [run_id], "the table does not list exactly the accepted run"
    ended = _stop_and_settle(ctx, glue, run_id)
    assert ended["Status"] == "STOPPED", f"the cancelled run ended {ended['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
