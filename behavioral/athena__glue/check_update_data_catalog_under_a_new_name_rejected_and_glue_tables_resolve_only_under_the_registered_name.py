"""update-data-catalog-under-a-new-name-rejected-and-glue-tables-resolve-only-under-the-registered-name."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = (
    "update-data-catalog-under-a-new-name-rejected-and-glue-tables-resolve-only-under-the-"
    "registered-name"
)
GROUP = "data-catalogs"
SERVICES = ["athena", "glue"]


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _drop_catalog(athena, name: str) -> None:
    try:
        athena.delete_data_catalog(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err["Message"]) != ("InvalidRequestException",
                                             f"DataCatalog {name} was not found"):
            raise


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected Athena to refuse the call, it answered {answer!r}")


def _catalog_names(athena) -> set[str]:
    names: set[str] = set()
    for page in athena.get_paginator("list_data_catalogs").paginate():
        names.update(c["CatalogName"] for c in page["DataCatalogsSummary"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A data catalog's name is fixed at registration: UpdateDataCatalog naming another name is
    refused and registers nothing, while the Glue tables keep resolving through the original
    name and an update under that name applies."""
    glue = ctx.client("glue")
    athena = ctx.client("athena")

    database = ctx.unique_name("sim2real_xsvc_dcname_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_database(Name=d),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "ledger",
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [{"Name": "amount", "Type": "bigint"},
                                          {"Name": "memo", "Type": "string"}]},
    })
    ctx.on_cleanup(_teardown(lambda d=database: glue.delete_table(DatabaseName=d, Name="ledger"),
                             "EntityNotFoundException"))

    registered = ctx.unique_name("sim2real-xsvc-dcname-")
    renamed = ctx.unique_name("sim2real-xsvc-dcnew-")
    params = {"catalog-id": ctx.account}
    athena.create_data_catalog(Name=registered, Type="GLUE", Description="original",
                               Parameters=params, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=registered: _drop_catalog(athena, n))
    ctx.on_cleanup(lambda n=renamed: _drop_catalog(athena, n))

    meta = athena.get_table_metadata(CatalogName=registered, DatabaseName=database,
                                     TableName="ledger")["TableMetadata"]
    cols = [(c["Name"], c["Type"]) for c in meta["Columns"]]
    assert cols == [("amount", "bigint"), ("memo", "string")], (
        f"the Glue table read through the registered catalog has columns {cols!r}"
    )

    got = _refused(lambda: athena.update_data_catalog(
        Name=renamed, Type="GLUE", Description="original", Parameters=params))
    assert got == ("InvalidRequestException", f"DataCatalog {renamed} does not exist."), (
        f"UpdateDataCatalog under a name never registered answered {got!r}"
    )
    got = _refused(lambda: athena.get_data_catalog(Name=renamed))
    assert got == ("InvalidRequestException", f"DataCatalog {renamed} was not found."), (
        f"GetDataCatalog for the name the update carried answered {got!r}"
    )
    got = _refused(lambda: athena.list_databases(CatalogName=renamed))
    assert got == ("InvalidRequestException", f"Cannot find catalog {renamed}."), (
        f"ListDatabases through the name the update carried answered {got!r}"
    )
    names = _catalog_names(athena)
    assert registered in names and renamed not in names, (
        f"ListDataCatalogs holds registered={registered in names!r}, new={renamed in names!r}"
    )

    athena.update_data_catalog(Name=registered, Type="GLUE", Description="revised",
                               Parameters=params)
    catalog = athena.get_data_catalog(Name=registered)["DataCatalog"]
    assert (catalog["Name"], catalog["Description"]) == (registered, "revised"), (
        f"after the update under its own name the catalog reads "
        f"{(catalog['Name'] == registered, catalog['Description'])!r}"
    )
    dbs = set()
    for page in athena.get_paginator("list_databases").paginate(CatalogName=registered):
        dbs.update(d["Name"] for d in page["DatabaseList"])
    assert database in dbs, "the Glue database is no longer listed through the registered catalog"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
