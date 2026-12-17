"""create-data-cells-filter-excluded-column-missing-from-table-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-cells-filter-excluded-column-missing-from-table-rejected"
GROUP = "lf-data-cells-filter-validation"
SERVICES = ["glue", "lakeformation"]


def _gone_ok(fn, *codes: str):
    """Teardown wrapper: swallow only the resource's not-found ``codes``."""

    def _w() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _w


def _denial(fn) -> tuple[str, str]:
    """What ``fn`` is refused with, as (code, message); success raises."""
    try:
        resp = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message", "")
    raise AssertionError(f"the request was accepted, answering {resp!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A column wildcard's exclusion list must name columns of the table: excluding a real one
    round-trips, and adding one the table lacks refuses the whole filter.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/APIReference/API_ColumnWildcard.html
    """
    glue = ctx.client("glue")
    lf = ctx.client("lakeformation")
    db = ctx.unique_name("sim2real_lfexc_").lower().replace("-", "_")
    table = "employees"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real excluded columns"})
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [
            {"Name": "emp_id", "Type": "int"},
            {"Name": "team", "Type": "string"},
            {"Name": "salary", "Type": "decimal(10,2)"},
        ]},
    })
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_table(DatabaseName=db, Name=table),
                            "EntityNotFoundException"))

    base = {"TableCatalogId": ctx.account, "DatabaseName": db, "TableName": table}
    good = dict(base, Name="hide_salary")
    lf.create_data_cells_filter(TableData=dict(
        good, ColumnWildcard={"ExcludedColumnNames": ["salary"]},
        RowFilter={"AllRowsWildcard": {}},
    ))
    ctx.on_cleanup(_gone_ok(lambda: lf.delete_data_cells_filter(**good), "EntityNotFoundException"))
    read = lf.get_data_cells_filter(**good)["DataCellsFilter"]
    excluded = read.get("ColumnWildcard", {}).get("ExcludedColumnNames")
    assert excluded == ["salary"], (
        f"the filter excluding a real column read back ColumnWildcard {read.get('ColumnWildcard')!r}"
    )

    bad = dict(base, Name="hide_bonus")
    got = _denial(lambda: lf.create_data_cells_filter(TableData=dict(
        bad, ColumnWildcard={"ExcludedColumnNames": ["salary", "bonus"]},
        RowFilter={"AllRowsWildcard": {}},
    )))
    assert got == ("InvalidInputException",
                   "One or more columns in the exclude columns list does not exist."), (
        f"excluding a column the table lacks answered {got!r}"
    )
    got = _denial(lambda: lf.get_data_cells_filter(**bad))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"the refused filter reads back as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
