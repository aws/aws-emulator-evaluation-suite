"""resource-link-chain-follows-only-the-first-link."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-link-chain-follows-only-the-first-link"
GROUP = "resource-links"
SERVICES = ["glue"]

_COLUMNS = [{"Name": "qty", "Type": "int"}]
_KEYS = [{"Name": "batch", "Type": "string"}]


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


def _values(glue, db: str, table: str) -> list[list[str]]:
    out: list[list[str]] = []
    for page in glue.get_paginator("get_partitions").paginate(DatabaseName=db, TableName=table):
        out.extend(p["Values"] for p in page["Partitions"])
    return sorted(out)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A link to a link is followed one hop only: partitions read through the first link are the
    target's, while the same read through the second link sees the first link's own (none).

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/resource-links-about.html
    """
    glue = ctx.client("glue")
    # The location is catalog metadata only: nothing in the check reads from it.
    sd = {"Columns": _COLUMNS, "Location": f"s3://{ctx.unique_name('unbound-')}/data/"}
    home = ctx.unique_name("rlch_home_")
    away = ctx.unique_name("rlch_away_")
    target = "lots"
    first = "lots_hop1"
    second = "lots_hop2"

    glue.create_database(DatabaseInput={"Name": home, "Description": "link target"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=home), "EntityNotFoundException"))
    glue.create_database(DatabaseInput={"Name": away, "Description": "link holder"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=away), "EntityNotFoundException"))
    glue.create_table(DatabaseName=home, TableInput={
        "Name": target, "TableType": "EXTERNAL_TABLE", "PartitionKeys": _KEYS,
        "StorageDescriptor": sd,
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=home, Name=target),
                             "EntityNotFoundException"))
    for batch in ("b1", "b2"):
        glue.create_partition(DatabaseName=home, TableName=target, PartitionInput={
            "Values": [batch], "StorageDescriptor": sd,
        })

    to_target = {"CatalogId": ctx.account, "DatabaseName": home, "Name": target}
    glue.create_table(DatabaseName=away, TableInput={"Name": first, "TargetTable": to_target})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=away, Name=first),
                             "EntityNotFoundException"))
    to_first = {"CatalogId": ctx.account, "DatabaseName": away, "Name": first}
    glue.create_table(DatabaseName=away, TableInput={"Name": second, "TargetTable": to_first})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=away, Name=second),
                             "EntityNotFoundException"))

    deadline = time.monotonic() + 60
    direct = _values(glue, away, first)
    while direct != [["b1"], ["b2"]]:
        assert time.monotonic() < deadline, f"partitions through the first link stayed {direct!r}"
        time.sleep(2)
        direct = _values(glue, away, first)

    chained = _values(glue, away, second)
    assert chained == [], (
        f"reading through a link to a link returned the final target's partitions {chained!r}"
    )

    # One hop lands on the first link, so the second link resolves to the first link's definition.
    hop = glue.get_table(DatabaseName=away, Name=second)["Table"]
    assert hop.get("Name") == second, f"GetTable on the second link answered for {hop.get('Name')!r}"
    assert hop.get("TargetTable") == to_target, (
        f"the second link resolved to a table whose TargetTable is {hop.get('TargetTable')!r}"
    )
    assert "PartitionKeys" not in hop, (
        f"the second link exposed partition keys {hop.get('PartitionKeys')!r} from beyond one hop"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
