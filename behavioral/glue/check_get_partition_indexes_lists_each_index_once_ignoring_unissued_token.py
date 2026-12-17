"""get-partition-indexes-lists-each-index-once-ignoring-unissued-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-partition-indexes-lists-each-index-once-ignoring-unissued-token"
GROUP = "partition-index"
SERVICES = ["glue"]

_INDEXES = {
    "by_year": ["year"],
    "by_year_month": ["year", "month"],
    "by_day": ["day"],
}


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


def _all_pages(glue, db: str, table: str, first_token: str | None = None) -> list[dict]:
    """Every descriptor GetPartitionIndexes returns, following NextToken to the end."""
    found, token = [], first_token
    for _ in range(20):
        page = glue.get_partition_indexes(
            DatabaseName=db, TableName=table, **({"NextToken": token} if token else {})
        )
        found.extend(page["PartitionIndexDescriptorList"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("GetPartitionIndexes still issued a NextToken after 20 pages")


def _shape(descriptors: list[dict]) -> list[tuple[str, list[str]]]:
    return sorted((d["IndexName"], [k["Name"] for k in d["Keys"]]) for d in descriptors)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetPartitionIndexes lists each of a table's three indexes exactly once with its keys, and
    a NextToken it never issued is ignored: the request returns that same full list.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/partition-indexes.html
    """
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real_pidx_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real"}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "events"
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "StorageDescriptor": {"Columns": [{"Name": "payload", "Type": "string"}]},
            "PartitionKeys": [{"Name": k, "Type": "string"} for k in ("year", "month", "day")],
        },
        PartitionIndexes=[{"IndexName": n, "Keys": keys} for n, keys in _INDEXES.items()],
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    expected = sorted((n, keys) for n, keys in _INDEXES.items())
    deadline = time.monotonic() + 120
    while True:
        listed = _all_pages(glue, db, table)
        if all(d["IndexStatus"] == "ACTIVE" for d in listed) and len(listed) == len(_INDEXES):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"indexes not all ACTIVE after 120 s: {listed!r}")
        time.sleep(2)

    names = [d["IndexName"] for d in listed]
    assert len(names) == len(set(names)), f"an index was listed twice: {names!r}"
    assert _shape(listed) == expected, f"GetPartitionIndexes listed {_shape(listed)!r}, expected {expected!r}"

    stray = _all_pages(glue, db, table, first_token="sim2real-unissued-token")
    assert _shape(stray) == expected, (
        f"with a NextToken it never issued, GetPartitionIndexes listed {_shape(stray)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
