"""rule-recommendation-run-defaults-to-five-workers-unless-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-recommendation-run-defaults-to-five-workers-unless-set"
GROUP = "data-quality"
SERVICES = ["glue", "iam"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_DOCUMENTED_DEFAULT = 5
_EXPLICIT = 2
_ENDED = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT"}
_SHIPMENTS = [(n, ("north", "south", "east")[n % 3], n * 7 % 50) for n in range(1, 31)]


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


def _data_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-xsvc-dqw-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)

    def empty_then_drop() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_then_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    return bucket


def _service_role(ctx, iam, bucket: str) -> str:
    """A role Glue may assume, able to read the check's bucket."""
    name = ctx.unique_name("sim2real-xsvc-dqw-svc-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SERVICE_POLICY), "NoSuchEntity"))
    reads = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-shipments", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-shipments"), "NoSuchEntity"))
    return arn


def _shipments_table(ctx, glue, bucket: str) -> tuple[str, str]:
    database = ctx.unique_name("sim2real_xsvc_dqw_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "shipments"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "shipment_id", "Type": "int"},
                        {"Name": "region", "Type": "string"},
                        {"Name": "weight", "Type": "int"}],
            "Location": f"s3://{bucket}/shipments/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"))
    return database, table


def _start(ctx, glue, **request) -> str:
    """Start a recommendation run, retrying while Glue cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return glue.start_data_quality_rule_recommendation_run(**request)["RunId"]
        except ClientError as exc:
            error = exc.response["Error"]
            settling = error["Code"] == "InvalidInputException" and error.get(
                "Message", "").startswith("Unable to assume role")
            if not settling or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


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


@tags("axis:happy-path", "cap:c3", "concern:representation", "depends:aws-managed-policy:AWSGlueServiceRole",
      "plane:control")
def run(ctx) -> None:
    """A rule recommendation run started without NumberOfWorkers reports the documented 5
    workers under the role it was given, while one started with NumberOfWorkers 2 reports 2.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_StartDataQualityRuleRecommendationRun.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = _data_bucket(ctx, s3)
    rows = "".join(f"{i},{r},{w}\n" for i, r, w in _SHIPMENTS)
    s3.put_object(Bucket=bucket, Key="shipments/part-0.csv", Body=rows.encode())
    role_arn = _service_role(ctx, iam, bucket)
    database, table = _shipments_table(ctx, glue, bucket)
    source = {"GlueTable": {"DatabaseName": database, "TableName": table}}

    unset_id = _start(ctx, glue, DataSource=source, Role=role_arn, Timeout=30)
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, glue, unset_id))
    assert re.fullmatch(r"dqrun-[0-9a-f]{40}", unset_id), f"RunId has an unexpected form: {unset_id!r}"
    unset = glue.get_data_quality_rule_recommendation_run(RunId=unset_id)
    assert (unset.get("NumberOfWorkers"), unset.get("Role")) == (_DOCUMENTED_DEFAULT, role_arn), (
        f"a run started without NumberOfWorkers reads NumberOfWorkers {unset.get('NumberOfWorkers')!r}, "
        f"its given role {unset.get('Role') == role_arn}"
    )
    # Glue records the table under the caller's own catalog.
    in_catalog = {"GlueTable": {**source["GlueTable"], "CatalogId": ctx.account}}
    assert unset["DataSource"] == in_catalog, f"the run reads DataSource {unset['DataSource']!r}"
    ended = _stop_and_settle(ctx, glue, unset_id)
    assert ended["Status"] == "STOPPED", f"the cancelled run ended {ended['Status']!r}"
    assert ended.get("NumberOfWorkers") == _DOCUMENTED_DEFAULT, (
        f"after it stopped the run reads NumberOfWorkers {ended.get('NumberOfWorkers')!r}"
    )

    set_id = _start(ctx, glue, DataSource=source, Role=role_arn, Timeout=30,
                    NumberOfWorkers=_EXPLICIT)
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, glue, set_id))
    assert set_id != unset_id, "the second run was handed the first run's RunId"
    explicit = glue.get_data_quality_rule_recommendation_run(RunId=set_id)
    assert explicit.get("NumberOfWorkers") == _EXPLICIT, (
        f"a run started with NumberOfWorkers {_EXPLICIT} reads {explicit.get('NumberOfWorkers')!r}"
    )
    stopped = _stop_and_settle(ctx, glue, set_id)
    assert stopped["Status"] == "STOPPED", f"the cancelled second run ended {stopped['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
