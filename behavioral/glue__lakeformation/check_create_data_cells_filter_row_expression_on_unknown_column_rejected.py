"""create-data-cells-filter-row-expression-on-unknown-column-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-cells-filter-row-expression-on-unknown-column-rejected"
GROUP = "lf-data-cells-filter-validation"
SERVICES = ["glue", "lakeformation"]


def _safe_delete(fn, *missing: str):
    """Cleanup for ``fn``: raises unless the error is one of the ``missing`` codes."""

    def _inner() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return _inner


def _err(fn) -> tuple[str, str]:
    """(Code, Message) of the refusal ``fn`` raises; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused but answered {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A row filter expression is checked against the Glue table's columns and partition keys:
    a predicate on either is accepted, one on a column the table lacks is refused, unsaved.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/dg/data-filtering.html
    """
    glue = ctx.client("glue")
    lf = ctx.client("lakeformation")
    db = ctx.unique_name("sim2real_lfrow_").lower().replace("-", "_")
    table = "readings"
    unknown = "humidity"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real row expressions"})
    ctx.on_cleanup(_safe_delete(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [
            {"Name": "sensor", "Type": "string"},
            {"Name": "celsius", "Type": "double"},
        ]},
        "PartitionKeys": [{"Name": "day", "Type": "string"}],
    })
    ctx.on_cleanup(_safe_delete(lambda: glue.delete_table(DatabaseName=db, Name=table),
                                "EntityNotFoundException"))

    loc = {"TableCatalogId": ctx.account, "DatabaseName": db, "TableName": table}
    accepted = {
        "on_column": "celsius > 30",
        "on_partition": "day = '2024-06-01'",
    }
    for name, expr in accepted.items():
        ident = dict(loc, Name=name)
        lf.create_data_cells_filter(TableData=dict(
            ident, ColumnWildcard={}, RowFilter={"FilterExpression": expr},
        ))
        ctx.on_cleanup(_safe_delete(lambda i=ident: lf.delete_data_cells_filter(**i),
                                    "EntityNotFoundException"))
        back = lf.get_data_cells_filter(**ident)["DataCellsFilter"]
        assert back["RowFilter"].get("FilterExpression") == expr, (
            f"filter {name!r} read back row filter {back['RowFilter']!r}, expected {expr!r}"
        )

    bad = dict(loc, Name="on_missing")
    got = _err(lambda: lf.create_data_cells_filter(TableData=dict(
        bad, ColumnWildcard={}, RowFilter={"FilterExpression": f"{unknown} > 80"},
    )))
    assert got == ("InvalidInputException",
                   f"Column {unknown} is neither partition or table columns."), (
        f"a row filter on a column the table lacks answered {got!r}"
    )
    got = _err(lambda: lf.get_data_cells_filter(**bad))
    assert got == ("EntityNotFoundException", "Entity Not Found"), (
        f"the refused filter reads back as {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
