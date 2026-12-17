"""create-data-cells-filter-column-missing-from-table-rejected-until-glue-adds-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-cells-filter-column-missing-from-table-rejected-until-glue-adds-it"
GROUP = "lf-data-cells-filter-validation"
SERVICES = ["glue", "lakeformation"]

_MISSING = "One or more columns in the filter does not exist."


def _cleanup(delete, *absent_codes: str):
    """A teardown for ``delete`` that tolerates only the given not-found codes."""

    def _do() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _do


def _refused(call) -> tuple[str, str]:
    """Error code and message of ``call``; raises if AWS accepted it."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused; it returned {answer!r}")


def _columns(names: list[str]) -> list[dict]:
    return [{"Name": n, "Type": "string"} for n in names]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataCellsFilter refuses a column the Glue table lacks and creates nothing, and
    the identical request succeeds once Glue UpdateTable adds that column to the table.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/APIReference/API_CreateDataCellsFilter.html
    """
    glue = ctx.client("glue")
    lf = ctx.client("lakeformation")
    db = ctx.unique_name("sim2real_lfcol_").lower().replace("-", "_")
    table = "accounts"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real filter columns"})
    ctx.on_cleanup(_cleanup(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": _columns(["account_id", "tier"])},
    })
    ctx.on_cleanup(_cleanup(lambda: glue.delete_table(DatabaseName=db, Name=table),
                            "EntityNotFoundException"))

    where = {"TableCatalogId": ctx.account, "DatabaseName": db, "TableName": table}
    control = dict(where, Name="known_columns")
    lf.create_data_cells_filter(TableData=dict(control, ColumnNames=["account_id", "tier"],
                                               RowFilter={"AllRowsWildcard": {}}))
    ctx.on_cleanup(_cleanup(lambda: lf.delete_data_cells_filter(**control),
                            "EntityNotFoundException"))
    seen = lf.get_data_cells_filter(**control)["DataCellsFilter"]
    assert sorted(seen["ColumnNames"]) == ["account_id", "tier"], (
        f"the control filter read back columns {seen['ColumnNames']!r}"
    )

    probe = dict(where, Name="with_balance")
    request = dict(probe, ColumnNames=["account_id", "balance"],
                   RowFilter={"AllRowsWildcard": {}})
    got = _refused(lambda: lf.create_data_cells_filter(TableData=request))
    assert got == ("InvalidInputException", _MISSING), (
        f"a filter naming a column the table lacks answered {got!r}"
    )
    got = _refused(lambda: lf.get_data_cells_filter(**probe))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"the refused filter reads back as {got!r}"
    )

    glue.update_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": _columns(["account_id", "tier", "balance"])},
    })
    ctx.on_cleanup(_cleanup(lambda: lf.delete_data_cells_filter(**probe),
                            "EntityNotFoundException"))
    # The catalog may take a moment to serve the new schema; retry only the missing-column answer.
    for attempt in range(10):
        try:
            lf.create_data_cells_filter(TableData=request)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _MISSING) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt * 0.5, 8))
    made = lf.get_data_cells_filter(**probe)["DataCellsFilter"]
    assert sorted(made["ColumnNames"]) == ["account_id", "balance"], (
        f"the filter created after the column was added reads columns {made['ColumnNames']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
