"""get-data-quality-ruleset-returns-every-member-create-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-data-quality-ruleset-returns-every-member-create-set"
GROUP = "data-quality"
SERVICES = ["glue"]

_DQDL = (
    'Rules = [\n'
    '    RowCount between 1 and 500,\n'
    '    IsComplete "sku",\n'
    '    ColumnValues "qty" >= 0\n'
    ']'
)


def _guard(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _delete_ruleset(glue, name: str) -> None:
    """Delete the ruleset and read until it is gone, so its key outlives it."""
    glue.delete_data_quality_ruleset(Name=name)
    for _ in range(30):
        try:
            glue.get_data_quality_ruleset(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"ruleset {name!r} still readable 60 s after its delete")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ruleset created with a description, DQDL text, target table and security configuration
    reads back through GetDataQualityRuleset with each of those members as given.
    """
    glue = ctx.client("glue")
    kms = ctx.client("kms")

    key_id = kms.create_key(
        Description="sim2real data quality asset key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    # last cleanup step: every ruleset using the key is deleted before the key is scheduled away
    ctx.on_cleanup(_guard(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"
    ))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    database = ctx.unique_name("sim2real_dqrt_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "inventory catalog"})
    ctx.on_cleanup(_guard(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))

    table = "stock_levels"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}],
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                    "Parameters": {"field.delim": "\t"},
                },
            },
        },
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))

    security = ctx.unique_name("sim2real-dqrt-sec-")
    glue.create_security_configuration(
        Name=security,
        EncryptionConfiguration={
            "S3Encryption": [{"S3EncryptionMode": "DISABLED"}],
            "CloudWatchEncryption": {"CloudWatchEncryptionMode": "DISABLED"},
            "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "DISABLED"},
            "DataQualityEncryption": {"DataQualityEncryptionMode": "SSE-KMS", "KmsKeyArn": key_arn},
        },
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_security_configuration(Name=security), "EntityNotFoundException"
    ))

    ruleset = ctx.unique_name("sim2real-dqrt-rules-")
    description = "stock rows are present, keyed and non-negative"
    target = {"TableName": table, "DatabaseName": database, "CatalogId": ctx.account}
    created = glue.create_data_quality_ruleset(
        Name=ruleset,
        Description=description,
        Ruleset=_DQDL,
        TargetTable=target,
        DataQualitySecurityConfiguration=security,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guard(
        lambda: _delete_ruleset(glue, ruleset), "EntityNotFoundException"
    ))
    assert created["Name"] == ruleset, f"CreateDataQualityRuleset answered Name {created['Name']!r}"

    got = glue.get_data_quality_ruleset(Name=ruleset)
    assert got["Name"] == ruleset, f"GetDataQualityRuleset Name {got['Name']!r}"
    assert got["Description"] == description, f"Description read back as {got.get('Description')!r}"
    assert got["Ruleset"] == _DQDL, f"Ruleset text read back as {got.get('Ruleset')!r}"
    assert got["DataQualitySecurityConfiguration"] == security, (
        f"DataQualitySecurityConfiguration read back as {got.get('DataQualitySecurityConfiguration')!r}"
    )
    read_target = got["TargetTable"]
    for member, value in target.items():
        assert read_target.get(member) == value, (
            f"TargetTable.{member} read back as {read_target.get(member)!r}, created with {value!r}"
        )
    assert got["LastModifiedOn"] >= got["CreatedOn"], (
        f"LastModifiedOn {got['LastModifiedOn']!r} precedes CreatedOn {got['CreatedOn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
