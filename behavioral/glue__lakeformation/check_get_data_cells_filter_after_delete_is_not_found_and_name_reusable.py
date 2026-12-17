"""get-data-cells-filter-after-delete-is-not-found-and-name-reusable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-data-cells-filter-after-delete-is-not-found-and-name-reusable"
GROUP = "lf-data-cells-filter-lifecycle"
SERVICES = ["glue", "lakeformation"]


def _undo(call, *gone_codes: str):
    """Cleanup that runs ``call`` and raises on anything but the resource's not-found codes."""

    def _go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _filter_names(lf, account: str, db: str, table: str) -> set[str]:
    names: set[str] = set()
    kwargs = {"Table": {"CatalogId": account, "DatabaseName": db, "Name": table}}
    while True:
        page = lf.list_data_cells_filter(**kwargs)
        names.update(f["Name"] for f in page["DataCellsFilters"])
        token = page.get("NextToken")
        if not token:
            return names
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted data cells filter reads as not found, refuses updates and leaves the list,
    and its name can be reused at once for a new filter whose version starts over.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/APIReference/API_GetDataCellsFilter.html
    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/data-filtering.html
    """
    glue = ctx.client("glue")
    lf = ctx.client("lakeformation")
    db = ctx.unique_name("sim2real_lfdel_").lower().replace("-", "_")
    table = "shipments"
    flt = "west_rows"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real data filter delete"})
    ctx.on_cleanup(_undo(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [
            {"Name": "shipment_id", "Type": "bigint"},
            {"Name": "region", "Type": "string"},
            {"Name": "weight", "Type": "double"},
        ]},
    })
    ctx.on_cleanup(_undo(lambda: glue.delete_table(DatabaseName=db, Name=table),
                         "EntityNotFoundException"))

    key = {"TableCatalogId": ctx.account, "DatabaseName": db, "TableName": table, "Name": flt}
    lf.create_data_cells_filter(TableData=dict(
        key, ColumnNames=["shipment_id", "region"],
        RowFilter={"FilterExpression": "region = 'west'"},
    ))
    ctx.on_cleanup(_undo(lambda: lf.delete_data_cells_filter(**key), "EntityNotFoundException"))

    before = lf.get_data_cells_filter(**key)["DataCellsFilter"]
    assert before["RowFilter"].get("FilterExpression") == "region = 'west'", (
        f"the live filter read back row filter {before['RowFilter']!r}"
    )
    created = before["VersionId"]
    assert isinstance(created, str) and re.fullmatch(r"[0-9]+", created), (
        f"the new filter's VersionId {created!r} is not a decimal version"
    )
    assert flt in _filter_names(lf, ctx.account, db, table), "the live filter is not listed"

    lf.update_data_cells_filter(TableData=dict(
        key, ColumnNames=["shipment_id", "region", "weight"],
        RowFilter={"FilterExpression": "region = 'west'"}, VersionId=created,
    ))
    moved = lf.get_data_cells_filter(**key)["DataCellsFilter"]["VersionId"]
    assert isinstance(moved, str) and re.fullmatch(r"[0-9]+", moved), (
        f"the updated filter's VersionId {moved!r} is not a decimal version"
    )
    assert moved != created, f"an update left the filter's version at {moved!r}"

    lf.delete_data_cells_filter(**key)

    deadline = time.monotonic() + 60
    while True:
        try:
            lf.get_data_cells_filter(**key)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted filter still reads back after 60 s")
        time.sleep(1)

    got = _refusal(lambda: lf.get_data_cells_filter(**key))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"reading the deleted filter answered {got!r}"
    )
    listed = _filter_names(lf, ctx.account, db, table)
    assert flt not in listed, f"the deleted filter is still listed: {sorted(listed)!r}"

    got = _refusal(lambda: lf.update_data_cells_filter(TableData=dict(
        key, ColumnNames=["shipment_id"], RowFilter={"AllRowsWildcard": {}},
    )))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"updating the deleted filter answered {got!r}"
    )

    lf.create_data_cells_filter(TableData=dict(
        key, ColumnNames=["weight"], RowFilter={"AllRowsWildcard": {}},
    ))
    again = lf.get_data_cells_filter(**key)["DataCellsFilter"]
    assert again["ColumnNames"] == ["weight"], (
        f"the reused name read back columns {again['ColumnNames']!r}, expected ['weight']"
    )
    assert "AllRowsWildcard" in again["RowFilter"], (
        f"the reused name read back row filter {again['RowFilter']!r}, expected all rows"
    )
    assert again["VersionId"] == created, (
        f"the filter created under a reused name has version {again['VersionId']!r}, "
        f"expected the fresh-create version {created!r}"
    )
    assert again["VersionId"] != moved, (
        f"the filter created under a reused name kept the deleted filter's version {moved!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
