"""dangling-table-resource-link-reads-rejected-until-target-exists."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dangling-table-resource-link-reads-rejected-until-target-exists"
GROUP = "resource-links"
SERVICES = ["glue"]

_COLUMNS = [{"Name": "status", "Type": "string"}]
_KEYS = [{"Name": "region_code", "Type": "string"}]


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


def _settled(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        assert time.monotonic() < deadline, f"{what} stayed {value!r}"
        time.sleep(2)
        value = read()
    return value


def _link_names(glue, db: str) -> set[str]:
    names: set[str] = set()
    for page in glue.get_paginator("get_tables").paginate(DatabaseName=db):
        names.update(t["Name"] for t in page["TableList"] if "TargetTable" in t)
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A table resource link to a table that does not exist is accepted, but partition reads
    through it are refused until the target is created, and refused again once it is dropped.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/resource-links-about.html
    """
    glue = ctx.client("glue")
    # The location is catalog metadata only: nothing in the check reads from it.
    sd = {"Columns": _COLUMNS, "Location": f"s3://{ctx.unique_name('unbound-')}/data/"}
    home = ctx.unique_name("rldg_home_")
    away = ctx.unique_name("rldg_away_")
    target = "shipments"
    link = "shipments_link"
    missing = ("EntityNotFoundException", f"Table {target} not found.")

    glue.create_database(DatabaseInput={"Name": home, "Description": "link target"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=home), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": away, "Description": "link holder"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=away), "EntityNotFoundException"))

    pointer = {"CatalogId": ctx.account, "DatabaseName": home, "Name": target}
    glue.create_table(DatabaseName=away, TableInput={"Name": link, "TargetTable": pointer})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=away, Name=link),
                             "EntityNotFoundException"))
    held = glue.get_table(DatabaseName=away, Name=link)["Table"]
    assert held.get("TargetTable") == pointer, f"the dangling link points at {held.get('TargetTable')!r}"

    before = _refusal(lambda: glue.get_partitions(DatabaseName=away, TableName=link))
    assert before == missing, f"GetPartitions through a link to a missing table answered {before!r}"

    glue.create_table(DatabaseName=home, TableInput={
        "Name": target, "TableType": "EXTERNAL_TABLE", "PartitionKeys": _KEYS,
        "StorageDescriptor": sd,
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=home, Name=target),
                             "EntityNotFoundException"))
    glue.create_partition(DatabaseName=home, TableName=target, PartitionInput={
        "Values": ["eu"], "StorageDescriptor": sd,
    })
    served = _settled(
        lambda: [p["Values"] for p in glue.get_partitions(DatabaseName=away, TableName=link)["Partitions"]],
        lambda v: v == [["eu"]], "partitions served through the link once the target exists",
    )
    assert served == [["eu"]], f"once the target exists the link served partitions {served!r}"

    glue.delete_table(DatabaseName=home, Name=target)
    assert link in _link_names(glue, away), "dropping the target also removed the resource link"
    after = _refusal(lambda: glue.get_partitions(DatabaseName=away, TableName=link))
    assert after == missing, f"GetPartitions through the link after the target was dropped answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
