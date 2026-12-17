"""data-quality-result-score-is-the-passed-share-of-its-rules."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-result-score-is-the-passed-share-of-its-rules"
GROUP = "data-quality"
SERVICES = ["glue", "iam"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_ENDED = {"STOPPED", "SUCCEEDED", "FAILED", "TIMEOUT"}
_PARCELS = [(n, ("small", "large")[n % 2], 100 + n) for n in range(1, 25)]
# Three rules hold on the rows above and one cannot: no parcel weighs over 1000.
_RULES = {
    "RowCount": f"RowCount = {len(_PARCELS)}",
    "Sizes": 'ColumnValues "size" in ["small","large"]',
    "Complete": 'IsComplete "parcel_id"',
    "Heavy": 'ColumnValues "grams" > 1000',
}
_EXPECTED = {"RowCount": "PASS", "Sizes": "PASS", "Complete": "PASS", "Heavy": "FAIL"}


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


def _parcel_table(ctx, glue, s3) -> tuple[str, str, str]:
    """A bucket holding the parcels CSV and a catalog table over it; returns (bucket, database, table)."""
    bucket = ctx.unique_name("sim2real-xsvc-dqs-").lower()[:63]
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
    body = "".join(f"{n},{size},{grams}\n" for n, size, grams in _PARCELS)
    s3.put_object(Bucket=bucket, Key="parcels/part-0.csv", Body=body.encode())

    database = ctx.unique_name("sim2real_xsvc_dqs_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "parcels"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "parcel_id", "Type": "int"},
                        {"Name": "size", "Type": "string"},
                        {"Name": "grams", "Type": "int"}],
            "Location": f"s3://{bucket}/parcels/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"))
    return bucket, database, table


def _evaluator_role(ctx, iam, bucket: str) -> str:
    """A role Glue may assume, able to read the check's bucket."""
    name = ctx.unique_name("sim2real-xsvc-dqs-svc-")[:64]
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
    iam.put_role_policy(RoleName=name, PolicyName="read-parcels", PolicyDocument=json.dumps(reads))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-parcels"), "NoSuchEntity"))
    return arn


def _start(glue, **request) -> str:
    """Start an evaluation run, retrying while Glue cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return glue.start_data_quality_ruleset_evaluation_run(**request)["RunId"]
        except ClientError as exc:
            error = exc.response["Error"]
            settling = error["Code"] == "InvalidInputException" and error.get(
                "Message", "").startswith("Unable to assume role")
            if not settling or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _settle(ctx, glue, run_id: str, *, cancel: bool) -> dict:
    """Poll ``run_id`` to an ended status, cancelling it first when ``cancel`` and it is still going."""
    if cancel and glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)["Status"] not in _ENDED:
        glue.cancel_data_quality_ruleset_evaluation_run(RunId=run_id)
    left = ctx.time_left()
    deadline = time.monotonic() + (1200.0 if left is None else max(30.0, min(1200.0, left - 90.0)))
    delay = 2.0
    while True:
        got = glue.get_data_quality_ruleset_evaluation_run(RunId=run_id)
        if got["Status"] in _ENDED:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluation run still {got['Status']!r} after its wait")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "depends:aws-managed-policy:AWSGlueServiceRole",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An evaluation run under the check's own role over rows it wrote scores the result as the share of
    rules that passed: three of four rules hold, so Score is 0.75 and never above 1.0.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-data-quality-api.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket, database, table = _parcel_table(ctx, glue, s3)
    role_arn = _evaluator_role(ctx, iam, bucket)
    target = {"DatabaseName": database, "TableName": table}
    ruleset = ctx.unique_name("sim2real-xsvc-dqs-rules-")
    dqdl = "Rules = [ " + ", ".join(_RULES.values()) + " ]"
    glue.create_data_quality_ruleset(Name=ruleset, Ruleset=dqdl, TargetTable=target,
                                     Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_data_quality_ruleset(Name=ruleset), "EntityNotFoundException"))

    run_id = _start(glue, DataSource={"GlueTable": target}, Role=role_arn, RulesetNames=[ruleset],
                    NumberOfWorkers=2, Timeout=30)
    ctx.on_cleanup(lambda: _settle(ctx, glue, run_id, cancel=True))
    done = _settle(ctx, glue, run_id, cancel=False)
    assert done["Status"] == "SUCCEEDED", (
        f"the evaluation run ended {done['Status']!r}: {done.get('ErrorString')!r}"
    )
    result_ids = done.get("ResultIds") or []
    assert len(result_ids) == 1, f"the run linked {len(result_ids)} results, expected 1"
    assert re.fullmatch(r"dqresult-[0-9a-f]{40}", result_ids[0]), (
        f"ResultId has an unexpected form: {result_ids[0]!r}"
    )

    result = glue.get_data_quality_result(ResultId=result_ids[0])
    assert (result["RulesetName"], result["DataSource"]["GlueTable"]["TableName"]) == (ruleset, table), (
        f"the result names ruleset {result['RulesetName'] == ruleset}, table "
        f"{result['DataSource']['GlueTable'].get('TableName')!r}"
    )
    by_rule = {r["Description"]: r["Result"] for r in result["RuleResults"]}
    expected = {_RULES[k]: v for k, v in _EXPECTED.items()}
    assert by_rule == expected, f"rule outcomes were {by_rule!r}, expected {expected!r}"
    passed = sum(1 for outcome in by_rule.values() if outcome == "PASS")
    share = passed / len(by_rule)
    assert result["Score"] == share, (
        f"Score {result['Score']!r} is not the {passed} of {len(by_rule)} passed rules ({share!r})"
    )
    assert 0.0 <= result["Score"] <= 1.0, f"Score {result['Score']!r} lies outside 0..1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
