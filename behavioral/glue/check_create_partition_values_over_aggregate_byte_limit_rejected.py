"""create-partition-values-over-aggregate-byte-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-partition-values-over-aggregate-byte-limit-rejected"
GROUP = "catalog-partitions"
SERVICES = ["glue"]

_LIMIT_MESSAGE = "Aggregated size of partition values cannot exceed 1024 bytes"
# Two-byte UTF-8 character: 250 of them are 500 bytes but only 250 characters.
_WIDE = "é" * 250


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _value_bytes(values: list[str]) -> int:
    """The size the catalog charges: each value's UTF-8 bytes plus one per value."""
    return sum(len(v.encode("utf-8")) + 1 for v in values)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A partition whose values, in UTF-8 bytes plus one per value, exceed 1024 is refused, not stored
    and not readable by those values, though each value is within its own length limit; the value
    set one byte smaller is stored.
    """
    glue = ctx.client("glue")
    db = ctx.unique_name("sim2real-behav-pbytes-")
    table = "events"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real partition bytes"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(
        DatabaseName=db,
        TableInput={
            "Name": table,
            "PartitionKeys": [{"Name": "site", "Type": "string"}, {"Name": "tag", "Type": "string"}],
            "StorageDescriptor": {
                "Columns": [{"Name": "payload", "Type": "string"}],
                "Location": f"s3://{db}/{table}/",
            },
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_table(DatabaseName=db, Name=table), "EntityNotFoundException")
    )

    at_limit = [_WIDE, "b" * 522]
    over_limit = [_WIDE, "b" * 523]
    assert _value_bytes(at_limit) == 1024 and _value_bytes(over_limit) == 1025, (
        f"value sizes are {_value_bytes(at_limit)} and {_value_bytes(over_limit)}, expected 1024 and 1025"
    )
    assert sum(len(v) for v in over_limit) < 1024, "the refused values must be short in characters"

    def partition(values: list[str], label: str) -> dict:
        return {
            "Values": values,
            "Parameters": {"label": label},
            "StorageDescriptor": {"Location": f"s3://{db}/{table}/{label}/"},
        }

    # Positive control: exactly at the aggregate limit is stored and readable.
    glue.create_partition(DatabaseName=db, TableName=table, PartitionInput=partition(at_limit, "at"))
    stored = glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=at_limit)["Partition"]
    assert stored["Values"] == at_limit, f"stored values differ: {[len(v) for v in stored['Values']]!r}"
    assert stored["Parameters"] == {"label": "at"}, f"stored parameters were {stored['Parameters']!r}"

    got = _refusal(
        lambda: glue.create_partition(
            DatabaseName=db, TableName=table, PartitionInput=partition(over_limit, "over")
        )
    )
    assert got == ("InvalidInputException", _LIMIT_MESSAGE), (
        f"one byte over the aggregate limit answered {got!r}, "
        f"expected ('InvalidInputException', {_LIMIT_MESSAGE!r})"
    )

    # A lookup by the same values is held to the same limit.
    lookup = _refusal(
        lambda: glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=over_limit)
    )
    assert lookup == ("InvalidInputException", _LIMIT_MESSAGE), (
        f"reading by the over-limit values answered {lookup!r}, "
        f"expected ('InvalidInputException', {_LIMIT_MESSAGE!r})"
    )
    listed = [
        p["Parameters"].get("label")
        for page in glue.get_paginator("get_partitions").paginate(DatabaseName=db, TableName=table)
        for p in page["Partitions"]
    ]
    assert listed == ["at"], f"the table lists partitions {listed!r}, expected only the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
