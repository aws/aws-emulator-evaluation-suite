"""update-configured-table-analysis-rule-replaces-list-policy."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-configured-table-analysis-rule-replaces-list-policy"
GROUP = "analysis-rules"
SERVICES = ["cleanrooms"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Updating a configured table's LIST analysis rule replaces its whole policy: Get then returns
    the new join and list columns and join operators, with the rule's type, table and createTime kept.

    Reference: https://docs.aws.amazon.com/clean-rooms/latest/apireference/API_UpdateConfiguredTableAnalysisRule.html
    """
    cr = ctx.client("cleanrooms")
    database, table = _glue_table(ctx, ctx.client("s3"), ctx.client("glue"))
    configured = _configured_table(ctx, cr, database, table)
    table_id = configured["id"]

    first = {"v1": {"list": {"joinColumns": ["shipment_ref"], "listColumns": ["carrier"]}}}
    created = cr.create_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST", analysisRulePolicy=first,
    )["analysisRule"]
    ctx.on_cleanup(_undo(
        lambda t=table_id: cr.delete_configured_table_analysis_rule(
            configuredTableIdentifier=t, analysisRuleType="LIST"),
        "ResourceNotFoundException"))

    second = {"v1": {"list": {
        "joinColumns": ["shipment_ref", "carrier"],
        "allowedJoinOperators": ["AND"],
        "listColumns": ["weight_band"],
    }}}
    out = cr.update_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST", analysisRulePolicy=second,
    )["analysisRule"]
    assert out["policy"] == second, f"UpdateConfiguredTableAnalysisRule returned policy {out['policy']!r}"
    assert out["type"] == "LIST", f"the updated rule has type {out['type']!r}"
    assert out["configuredTableId"] == table_id, "the updated rule names another configured table"
    assert out["configuredTableArn"] == configured["arn"], "the updated rule names another configured table arn"

    read = cr.get_configured_table_analysis_rule(
        configuredTableIdentifier=table_id, analysisRuleType="LIST")["analysisRule"]
    assert read["policy"] == second, f"GetConfiguredTableAnalysisRule returned policy {read['policy']!r}"
    assert "carrier" not in read["policy"]["v1"]["list"]["listColumns"], (
        "the old listColumns survived the update instead of being replaced"
    )
    assert read["createTime"] == created["createTime"], (
        f"createTime moved from {created['createTime']!r} to {read['createTime']!r}"
    )
    assert read["updateTime"] >= read["createTime"], (
        f"updateTime {read['updateTime']!r} is earlier than createTime {read['createTime']!r}"
    )

    types = cr.get_configured_table(configuredTableIdentifier=table_id)["configuredTable"]["analysisRuleTypes"]
    assert types == ["LIST"], f"the configured table lists analysis rule types {types!r}, expected ['LIST']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
