"""update-data-cells-filter-with-stale-version-id-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-data-cells-filter-with-stale-version-id-rejected"
GROUP = "lf-data-cells-filter-versioning"
SERVICES = ["glue", "lakeformation"]

_STALE = ("Update to cell filter failed due to a concurrent modification. "
          "Version id in the request may not be up-to-date.")


def _teardown(call, *not_found: str):
    """Run ``call`` at cleanup; only the named not-found codes count as already gone."""

    def _run() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return _run


def _rejected(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; raises when it succeeds."""
    try:
        result = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateDataCellsFilter carrying a VersionId that an earlier update superseded is refused,
    leaves the filter as it was, and the same change with the current VersionId lands.

    Reference: https://docs.aws.amazon.com/lake-formation/latest/APIReference/API_UpdateDataCellsFilter.html
    """
    glue = ctx.client("glue")
    lf = ctx.client("lakeformation")
    db = ctx.unique_name("sim2real_lfver_").lower().replace("-", "_")
    table = "patients"

    glue.create_database(DatabaseInput={"Name": db, "Description": "sim2real data filter versions"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [
            {"Name": "patient_id", "Type": "int"},
            {"Name": "clinic", "Type": "string"},
            {"Name": "diagnosis", "Type": "string"},
        ]},
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    ident = {"TableCatalogId": ctx.account, "DatabaseName": db, "TableName": table,
             "Name": "clinic_view"}
    rows = {"FilterExpression": "clinic = 'north'"}
    lf.create_data_cells_filter(TableData=dict(ident, ColumnNames=["patient_id", "clinic"],
                                               RowFilter=rows))
    ctx.on_cleanup(_teardown(lambda: lf.delete_data_cells_filter(**ident),
                             "EntityNotFoundException"))

    first = lf.get_data_cells_filter(**ident)["DataCellsFilter"]["VersionId"]
    assert isinstance(first, str) and re.fullmatch(r"[0-9]+", first), (
        f"initial VersionId {first!r} is not a decimal version"
    )

    lf.update_data_cells_filter(TableData=dict(ident, ColumnNames=["patient_id"], RowFilter=rows,
                                               VersionId=first))
    after_one = lf.get_data_cells_filter(**ident)["DataCellsFilter"]
    second = after_one["VersionId"]
    assert isinstance(second, str) and re.fullmatch(r"[0-9]+", second), (
        f"VersionId after one update {second!r} is not a decimal version"
    )
    assert sorted(after_one["ColumnNames"]) == ["patient_id"], (
        f"the update with the current version left columns {after_one['ColumnNames']!r}"
    )
    assert second == str(int(first) + 1), (
        f"an update moved the version from {first!r} to {second!r}, expected one step"
    )

    got = _rejected(lambda: lf.update_data_cells_filter(TableData=dict(
        ident, ColumnNames=["patient_id", "diagnosis"], RowFilter=rows, VersionId=first,
    )))
    assert got == ("ConcurrentModificationException", _STALE), (
        f"an update carrying superseded version {first!r} answered {got!r}"
    )
    held = lf.get_data_cells_filter(**ident)["DataCellsFilter"]
    assert sorted(held["ColumnNames"]) == ["patient_id"], (
        f"the refused update still changed the columns to {held['ColumnNames']!r}"
    )
    assert held["VersionId"] == second, (
        f"the refused update moved the version from {second!r} to {held['VersionId']!r}"
    )

    lf.update_data_cells_filter(TableData=dict(
        ident, ColumnNames=["patient_id", "diagnosis"], RowFilter=rows, VersionId=second,
    ))
    final = lf.get_data_cells_filter(**ident)["DataCellsFilter"]
    assert sorted(final["ColumnNames"]) == ["diagnosis", "patient_id"], (
        f"the update with the current version read back columns {final['ColumnNames']!r}"
    )
    assert final["VersionId"] == str(int(second) + 1), (
        f"the accepted update left version {final['VersionId']!r} after {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
