"""integration-table-properties-update-keeps-omitted-partition-spec."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-table-properties-update-keeps-omitted-partition-spec"
GROUP = "zero-etl"
SERVICES = ["glue"]

# The not-found template around the target ARN; the ARN's Region, account and name are masked.
_NOT_FOUND_HEAD = "The target resource "
_NOT_FOUND_TAIL = " is not found."
_DATABASE_ARN = re.compile(r"arn:aws:glue:[a-z0-9-]+:\d{12}:database/[A-Za-z0-9_-]+")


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


def _assert_not_found(refused: tuple[str, str], what: str) -> None:
    code, message = refused
    assert code == "EntityNotFoundException", f"{what} gave code {code!r}, expected 'EntityNotFoundException'"
    assert message.startswith(_NOT_FOUND_HEAD) and message.endswith(_NOT_FOUND_TAIL), (
        f"{what} gave a message off the not-found template: {message!r}"
    )
    named = message[len(_NOT_FOUND_HEAD):-len(_NOT_FOUND_TAIL)]
    assert _DATABASE_ARN.fullmatch(named), f"{what} names a target off the database ARN shape: {named!r}"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateIntegrationTableProperties changes the target config fields it names and keeps the
    ones it omits: a later read returns the new unnest mode and target name beside the partition
    spec set at create, and once deleted the properties read not-found.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateIntegrationTableProperties.html
    """
    glue = ctx.client("glue")
    account = ctx.client("sts").get_caller_identity()["Account"]

    database = ctx.unique_name("sim2real_itpupd_db_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    db_arn = f"arn:aws:glue:{ctx.region}:{account}:database/{database}"
    table = ctx.unique_name("sim2real_itpupd_tbl_")

    partition = [{"FieldName": "region_code", "FunctionSpec": "identity"}]
    glue.create_integration_table_properties(
        ResourceArn=db_arn,
        TableName=table,
        TargetTableConfig={"UnnestSpec": "TOPLEVEL", "PartitionSpec": partition, "TargetTableName": f"{table}_first"},
    )
    ctx.on_cleanup(_teardown(
        lambda a=db_arn, t=table: glue.delete_integration_table_properties(ResourceArn=a, TableName=t),
        "EntityNotFoundException",
    ))
    created = glue.get_integration_table_properties(ResourceArn=db_arn, TableName=table).get("TargetTableConfig", {})
    assert created.get("PartitionSpec") == partition, f"PartitionSpec after create is {created.get('PartitionSpec')!r}"

    glue.update_integration_table_properties(
        ResourceArn=db_arn,
        TableName=table,
        TargetTableConfig={"UnnestSpec": "FULL", "TargetTableName": f"{table}_second"},
    )

    got = glue.get_integration_table_properties(ResourceArn=db_arn, TableName=table)
    assert got["ResourceArn"] == db_arn, f"read back ResourceArn {got.get('ResourceArn')!r}, expected the database ARN"
    assert got["TableName"] == table, f"read back TableName {got.get('TableName')!r}, expected {table!r}"
    target = got.get("TargetTableConfig", {})
    assert target.get("UnnestSpec") == "FULL", f"UnnestSpec after update is {target.get('UnnestSpec')!r}"
    assert target.get("TargetTableName") == f"{table}_second", (
        f"TargetTableName after update is {target.get('TargetTableName')!r}, expected {table + '_second'!r}"
    )
    assert target.get("PartitionSpec") == partition, (
        f"an update that omits PartitionSpec reads it back as {target.get('PartitionSpec')!r}, expected the created one"
    )

    glue.delete_integration_table_properties(ResourceArn=db_arn, TableName=table)
    gone = _refusal(lambda: glue.get_integration_table_properties(ResourceArn=db_arn, TableName=table))
    _assert_not_found(gone, "reading deleted table properties")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
