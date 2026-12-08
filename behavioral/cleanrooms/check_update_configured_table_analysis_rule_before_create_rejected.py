"""update-configured-table-analysis-rule-before-create-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configured-table-analysis-rule-before-create-rejected"
GROUP = "analysis-rules"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_POLICY = {"v1": {"list": {"joinColumns": ["shipment_ref"], "listColumns": ["weight_band"]}}}


def _undo(fn, *codes):
    """A cleanup that runs ``fn``; only the named not-found codes mean the resource is already gone."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_it


def _glue_table(ctx, s3, glue):
    """An S3 bucket of the check's own and a Glue table over a prefix in it."""
    bucket = ctx.unique_name("sim2real-ctar-data-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_undo(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    database = ctx.unique_name("sim2real_ctar_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_undo(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    table = "shipments"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [
                    {"Name": "shipment_ref", "Type": "string"},
                    {"Name": "carrier", "Type": "string"},
                    {"Name": "weight_band", "Type": "string"},
                ],
                "Location": f"s3://{bucket}/shipments/",
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": ","},
                },
            },
        },
    )
    ctx.on_cleanup(_undo(lambda d=database, t=table: glue.delete_table(DatabaseName=d, Name=t),
                         "EntityNotFoundException"))
    return database, table


def _configured_table(ctx, cr, database, table):
    created = cr.create_configured_table(
        name=ctx.unique_name("sim2real-ctar-ct-"),
        tableReference={"glue": {"databaseName": database, "tableName": table}},
        allowedColumns=["shipment_ref", "carrier", "weight_band"],
        analysisMethod="DIRECT_QUERY",
        tags={"sim2real": CHECK},
    )["configuredTable"]
    table_id = created["id"]
    ctx.on_cleanup(_undo(lambda t=table_id: cr.delete_configured_table(configuredTableIdentifier=t),
                         "ResourceNotFoundException"))
    assert _UUID.match(table_id), f"configured table id {table_id!r} is not a UUID"
    return created


def _refused(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _masked(refusal, **ids):
    """The (code, message) refusal with each run-specific id replaced by its ``<name>`` placeholder."""
    code, message = refusal
    for name, value in ids.items():
        message = (message or "").replace(value, f"<{name}>")
    return code, message


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating a LIST analysis rule a configured table does not have yet is refused with
    ResourceNotFoundException and creates no rule; once the rule exists the identical update succeeds.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_UpdateConfiguredTableAnalysisRule.html
    """
    cr = ctx.client("cleanrooms")
    database, table = _glue_table(ctx, ctx.client("s3"), ctx.client("glue"))
    table_id = _configured_table(ctx, cr, database, table)["id"]

    def update():
        return cr.update_configured_table_analysis_rule(
            configuredTableIdentifier=table_id, analysisRuleType="LIST", analysisRulePolicy=_POLICY)

    # The service reports a LIST rule under its type name INTERSECTION_LIST.
    want = (
        "ResourceNotFoundException",
        "No such analysis rule with configuredTableId: <table_id> and type INTERSECTION_LIST",
    )
    got = _masked(_refused(update), table_id=table_id)
    assert got == want, f"updating a rule that does not exist gave {got!r}, expected {want!r}"

    absent = _masked(_refused(lambda: cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST")), table_id=table_id)
    assert absent == want, f"after the refused update, reading the rule gave {absent!r}, expected {want!r}"
    types = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]["analysisRuleTypes"]
    assert types == [], f"the configured table lists analysis rule types {types!r} after the refusal"

    cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST",
        analysisRulePolicy={"v1": {"list": {"joinColumns": ["shipment_ref"], "listColumns": ["carrier"]}}},
    )
    ctx.on_cleanup(_undo(
        lambda t=table_id: cr.delete_configured_table_analysis_rule(
            configuredTableIdentifier=t, analysisRuleType="LIST"),
        "ResourceNotFoundException"))

    restored = update()["analysisRule"]
    assert restored["policy"] == _POLICY, f"the identical update now returned policy {restored['policy']!r}"
    read = cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST")["analysisRule"]
    assert read["policy"] == _POLICY, f"GetConfiguredTableAnalysisRule returned policy {read['policy']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
