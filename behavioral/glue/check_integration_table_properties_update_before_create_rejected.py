"""integration-table-properties-update-before-create-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-table-properties-update-before-create-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Updating integration table properties that were never created for a table of an existing
    database is refused and creates nothing; once created, the identical update succeeds.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateIntegrationTableProperties.html
    """
    glue = ctx.client("glue")
    account = ctx.client("sts").get_caller_identity()["Account"]

    database = ctx.unique_name("sim2real_itpnew_db_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d), "EntityNotFoundException"))
    db_arn = f"arn:aws:glue:{ctx.region}:{account}:database/{database}"
    table = ctx.unique_name("sim2real_itpnew_tbl_")
    ctx.on_cleanup(_teardown(
        lambda a=db_arn, t=table: glue.delete_integration_table_properties(ResourceArn=a, TableName=t),
        "EntityNotFoundException",
    ))
    change = {"UnnestSpec": "NOUNNEST", "TargetTableName": f"{table}_out"}

    refused = _refusal(lambda: glue.update_integration_table_properties(
        ResourceArn=db_arn, TableName=table, TargetTableConfig=change,
    ))
    _assert_not_found(refused, "updating properties that were never created")
    absent = _refusal(lambda: glue.get_integration_table_properties(ResourceArn=db_arn, TableName=table))
    _assert_not_found(absent, "after the refused update, reading the properties")

    glue.create_integration_table_properties(
        ResourceArn=db_arn, TableName=table, TargetTableConfig={"UnnestSpec": "TOPLEVEL"},
    )
    glue.update_integration_table_properties(ResourceArn=db_arn, TableName=table, TargetTableConfig=change)
    target = glue.get_integration_table_properties(ResourceArn=db_arn, TableName=table).get("TargetTableConfig", {})
    assert target.get("UnnestSpec") == "NOUNNEST", f"UnnestSpec after the accepted update is {target.get('UnnestSpec')!r}"
    assert target.get("TargetTableName") == f"{table}_out", (
        f"TargetTableName after the accepted update is {target.get('TargetTableName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
