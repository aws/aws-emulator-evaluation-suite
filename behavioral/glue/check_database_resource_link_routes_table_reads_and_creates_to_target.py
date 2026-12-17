"""database-resource-link-routes-table-reads-and-creates-to-target."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "database-resource-link-routes-table-reads-and-creates-to-target"
GROUP = "resource-links"
SERVICES = ["glue"]

_COLUMNS = [{"Name": "sku", "Type": "string"}]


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


def _tables(glue, db: str) -> dict[str, str]:
    """Table name -> the DatabaseName each listed table reports, over every page."""
    out: dict[str, str] = {}
    for page in glue.get_paginator("get_tables").paginate(DatabaseName=db):
        out.update({t["Name"]: t["DatabaseName"] for t in page["TableList"]})
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A database resource link lists its target's tables and creates new tables in the target;
    deleting the link leaves the target database and its tables in place.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/resource-links-about.html
    """
    glue = ctx.client("glue")
    home = ctx.unique_name("dbrl_home_")
    alias = ctx.unique_name("dbrl_alias_")

    glue.create_database(DatabaseInput={"Name": home, "Description": "link target"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=home), "EntityNotFoundException"))
    glue.create_table(DatabaseName=home, TableInput={
        "Name": "catalogue", "TableType": "EXTERNAL_TABLE", "StorageDescriptor": {"Columns": _COLUMNS},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=home, Name="catalogue"),
                             "EntityNotFoundException"))

    pointer = {"CatalogId": ctx.account, "DatabaseName": home}
    glue.create_database(DatabaseInput={"Name": alias, "TargetDatabase": pointer})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=alias), "EntityNotFoundException"))
    linked = glue.get_database(Name=alias)["Database"]
    assert linked.get("TargetDatabase") == pointer, (
        f"the database link points at {linked.get('TargetDatabase')!r}"
    )

    listed = _tables(glue, alias)
    assert listed == {"catalogue": home}, f"GetTables through the database link listed {listed!r}"

    # A table created under the link name is a write into the target database.
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=home, Name="returns"),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=alias, TableInput={
        "Name": "returns", "TableType": "EXTERNAL_TABLE", "StorageDescriptor": {"Columns": _COLUMNS},
    })
    deadline = time.monotonic() + 60
    in_home = _tables(glue, home)
    while "returns" not in in_home:
        assert time.monotonic() < deadline, f"the target database still lists only {in_home!r}"
        time.sleep(2)
        in_home = _tables(glue, home)
    assert in_home == {"catalogue": home, "returns": home}, (
        f"after a create through the link the target database lists {in_home!r}"
    )

    glue.delete_database(Name=alias)
    code, message = _refusal(lambda: glue.get_database(Name=alias))
    assert (code == "EntityNotFoundException" and message.startswith("Database ")
            and message.endswith(" not found.")), (
        f"GetDatabase on the deleted link answered {(code, message)!r}"
    )
    kept = _tables(glue, home)
    assert kept == {"catalogue": home, "returns": home}, (
        f"deleting the database link changed the target's tables to {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
