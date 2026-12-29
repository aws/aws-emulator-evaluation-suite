"""job-only-custom-rule-with-comparison-controls-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'job-only-custom-rule-with-comparison-controls-rejected'
GROUP = 'analysis-rules'
SERVICES = ['cleanrooms', 'glue', 's3']

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn) -> tuple:
    """``(code, message)`` of the refusal; an accepted request raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom rule that allows only jobs (ANY_JOB) cannot carry comparisonControls: create and
    update are refused with ValidationException, while the same rule without them is stored.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/userguide/custom-considerations.html
    """
    cr = ctx.client("cleanrooms")
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    owner = ctx.account
    tag = {"sim2real": CHECK}

    bucket = ctx.unique_name("sim2real-crjobonly-").lower()
    params = {"Bucket": bucket}
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="ledger/part.csv", Body=b"account_ref,tier\nk1,gold\nk2,base\n")

    schema = ctx.unique_name("sim2real_crjobonly_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": schema})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=schema), "EntityNotFoundException"))
    glue.create_table(DatabaseName=schema, TableInput={
        "Name": "ledger",
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "skip.header.line.count": "1"},
        "StorageDescriptor": {
            "Columns": [{"Name": "account_ref", "Type": "string"}, {"Name": "tier", "Type": "string"}],
            "Location": f"s3://{bucket}/ledger/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })

    table = cr.create_configured_table(
        name=ctx.unique_name("sim2real-crjobonly-"),
        tableReference={"glue": {"databaseName": schema, "tableName": "ledger"}},
        allowedColumns=["account_ref", "tier"], analysisMethod="DIRECT_JOB", tags=tag,
    )["configuredTable"]
    table_id = table["id"]
    ctx.on_cleanup(_teardown(lambda: cr.delete_configured_table(configuredTableIdentifier=table_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, table_id), f"configured table id has length {len(table_id)}"
    assert table["analysisMethod"] == "DIRECT_JOB", f"table reads {table['analysisMethod']!r}"

    jobs_only = {"allowedAnalyses": ["ANY_JOB"], "allowedAnalysisProviders": [owner]}
    compare = {"allowedLiteralComparisonColumns": ["tier"],
               "allowedColumnComparisonColumns": ["account_ref"]}

    def put(op, policy):
        return op(configuredTableIdentifier=table_id, analysisRuleType="CUSTOM",
                  analysisRulePolicy={"v1": {"custom": policy}})

    refused = _error_of(lambda: put(cr.create_configured_table_analysis_rule,
                                    {**jobs_only, "comparisonControls": compare}))
    assert refused == ("ValidationException", "Comparison controls cannot be configured when only "
                                              "the job wildcard is used in allowedAnalyses."), (
        f"creating a job-only rule with comparisonControls answered {refused!r}")

    missing = _error_of(lambda: cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM"))
    assert missing == ("ResourceNotFoundException",
                       f"No such analysis rule with configuredTableId: {table_id} and type CUSTOM"), (
        f"after the refused create the rule read answered {missing!r}, expected not found")

    made = put(cr.create_configured_table_analysis_rule, jobs_only)["analysisRule"]
    assert made["policy"]["v1"]["custom"]["allowedAnalyses"] == ["ANY_JOB"], (
        f"the stored job-only rule is {made['policy']!r}")

    again = _error_of(lambda: put(cr.update_configured_table_analysis_rule,
                                  {**jobs_only, "comparisonControls": compare}))
    assert again == refused, (
        f"updating the job-only rule to add comparisonControls answered {again!r}, "
        f"not the create's refusal {refused!r}")

    kept = cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="CUSTOM")["analysisRule"]
    custom = kept["policy"]["v1"]["custom"]
    assert "comparisonControls" not in custom, (
        f"the refused update still left comparisonControls on the rule: {custom!r}")
    assert custom["allowedAnalyses"] == ["ANY_JOB"], f"the stored rule changed to {custom!r}"

    stop = time.monotonic() + 30
    listed = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]
    while True:
        if listed.get("analysisRuleTypes") == ["CUSTOM"] or time.monotonic() > stop:
            break
        time.sleep(2)
        listed = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]
    assert listed.get("analysisRuleTypes") == ["CUSTOM"], (
        f"the configured table lists rule types {listed.get('analysisRuleTypes')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
