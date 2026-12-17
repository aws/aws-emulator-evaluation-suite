"""table-resource-link-reads-and-writes-target-partitions."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-resource-link-reads-and-writes-target-partitions"
GROUP = "resource-links"
SERVICES = ["glue"]

_COLUMNS = [{"Name": "reading", "Type": "double"}, {"Name": "sensor", "Type": "string"}]
_KEYS = [{"Name": "day", "Type": "string"}]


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


def _partition_days(glue, db: str, table: str) -> list[str]:
    """Every partition value of ``db.table``, following NextToken to the end."""
    days: list[str] = []
    for page in glue.get_paginator("get_partitions").paginate(DatabaseName=db, TableName=table):
        days.extend(p["Values"][0] for p in page["Partitions"])
    return days


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A table resource link stands in for its target: reads through the link return the target's
    schema and partitions, and a partition created through the link lands in the target table.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/resource-links-about.html
    """
    glue = ctx.client("glue")
    # The location is catalog metadata only: nothing in the check reads from it.
    sd = {"Columns": _COLUMNS, "Location": f"s3://{ctx.unique_name('unbound-')}/data/"}
    home = ctx.unique_name("rl_home_")
    away = ctx.unique_name("rl_away_")
    target = "readings"
    link = "readings_link"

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
    glue.create_partition(DatabaseName=home, TableName=target, PartitionInput={
        "Values": ["d1"], "Parameters": {"written_via": "target"},
        "StorageDescriptor": sd,
    })

    pointer = {"CatalogId": ctx.account, "DatabaseName": home, "Name": target}
    glue.create_table(DatabaseName=away, TableInput={"Name": link, "TargetTable": pointer})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=away, Name=link),
                             "EntityNotFoundException"))

    seen = glue.get_table(DatabaseName=away, Name=link)["Table"]
    assert (seen["Name"], seen["DatabaseName"]) == (link, away), (
        f"GetTable on the link answered for {(seen.get('Name'), seen.get('DatabaseName'))!r}"
    )
    assert seen.get("TargetTable") == pointer, f"link TargetTable is {seen.get('TargetTable')!r}"
    assert seen.get("PartitionKeys") == _KEYS, (
        f"the link should expose the target's partition keys, got {seen.get('PartitionKeys')!r}"
    )
    columns = seen.get("StorageDescriptor", {}).get("Columns")
    assert columns == _COLUMNS, f"the link should expose the target's columns, got {columns!r}"

    via_link = glue.get_partition(DatabaseName=away, TableName=link, PartitionValues=["d1"])["Partition"]
    assert (via_link["DatabaseName"], via_link["TableName"]) == (home, target), (
        "a partition read through the link should name the target table, got "
        f"{(via_link.get('DatabaseName'), via_link.get('TableName'))!r}"
    )
    assert via_link.get("Parameters") == {"written_via": "target"}, (
        f"partition read through the link carries {via_link.get('Parameters')!r}"
    )

    glue.create_partition(DatabaseName=away, TableName=link, PartitionInput={
        "Values": ["d2"], "Parameters": {"written_via": "link"},
        "StorageDescriptor": sd,
    })

    deadline = time.monotonic() + 60
    days = _partition_days(glue, home, target)
    while sorted(days) != ["d1", "d2"]:
        assert time.monotonic() < deadline, f"target table partitions stayed {sorted(days)!r}"
        time.sleep(2)
        days = _partition_days(glue, home, target)
    landed = glue.get_partition(DatabaseName=home, TableName=target, PartitionValues=["d2"])["Partition"]
    assert landed.get("Parameters") == {"written_via": "link"}, (
        f"the partition written through the link reads back from the target as {landed.get('Parameters')!r}"
    )
    through = sorted(_partition_days(glue, away, link))
    assert through == ["d1", "d2"], f"GetPartitions through the link listed {through!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
