"""resource-link-with-storage-descriptor-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-link-with-storage-descriptor-rejected"
GROUP = "resource-links"
SERVICES = ["glue"]

_COLUMNS = [{"Name": "amount", "Type": "bigint"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTable refuses a table input that is both a resource link and a table with its own
    storage descriptor and location, and creates nothing; the same link without it is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/aws-glue-api-catalog-tables.html
    """
    glue = ctx.client("glue")
    # The location is catalog metadata only: nothing in the check reads from it.
    sd = {"Columns": _COLUMNS, "Location": f"s3://{ctx.unique_name('unbound-')}/data/"}
    home = ctx.unique_name("rlsd_home_")
    away = ctx.unique_name("rlsd_away_")
    target = "ledger"
    link = "ledger_alias"

    glue.create_database(DatabaseInput={"Name": home, "Description": "link target"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=home), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": away, "Description": "link holder"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=away), "EntityNotFoundException"))
    glue.create_table(DatabaseName=home, TableInput={
        "Name": target, "TableType": "EXTERNAL_TABLE", "StorageDescriptor": sd,
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=home, Name=target),
                             "EntityNotFoundException"))

    pointer = {"CatalogId": ctx.account, "DatabaseName": home, "Name": target}
    # A refused create that is wrongly accepted still leaves a table to delete.
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=away, Name=link),
                             "EntityNotFoundException"))
    got = _refusal(lambda: glue.create_table(DatabaseName=away, TableInput={
        "Name": link, "TargetTable": pointer, "StorageDescriptor": sd,
    }))
    assert got == (
        "InvalidInputException",
        "Resource path / storage descriptor and resource link cannot exist together in a table!",
    ), f"a link carrying a storage descriptor was refused with {got!r}"

    absent = _refusal(lambda: glue.get_table(DatabaseName=away, Name=link))
    assert absent == ("EntityNotFoundException", "Entity Not Found"), (
        f"after the refused create, GetTable on the link name answered {absent!r}"
    )

    glue.create_table(DatabaseName=away, TableInput={"Name": link, "TargetTable": pointer})
    made = glue.get_table(DatabaseName=away, Name=link)["Table"]
    assert made.get("TargetTable") == pointer, (
        f"the link created without a descriptor points at {made.get('TargetTable')!r}"
    )
    assert made.get("StorageDescriptor", {}).get("Columns") == _COLUMNS, (
        f"the accepted link resolves to columns {made.get('StorageDescriptor', {}).get('Columns')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
