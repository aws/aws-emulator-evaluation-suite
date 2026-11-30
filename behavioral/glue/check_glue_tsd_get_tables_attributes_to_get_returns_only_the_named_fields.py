"""glue-tsd-get-tables-attributes-to-get-returns-only-the-named-fields."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "glue-tsd-get-tables-attributes-to-get-returns-only-the-named-fields"
GROUP = "catalog-enumeration"
SERVICES = ["glue"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetTables with AttributesToGet NAME lists the same tables as a full listing without their
    storage descriptors, and NAME plus TABLE_TYPE adds each table's real type.
    """
    glue = ctx.client("glue")
    db = _database(ctx, _sql_name(ctx, "sim2real_tsd_attr_"))
    loc = f"s3://{ctx.unique_name('sim2real-tsd-attr-').lower()}/data/"
    _table(ctx, db, _table_input("orders", loc))
    _table(ctx, db, _table_input("customers", loc))
    _table(ctx, db, _table_input("recent_orders", loc, TableType="VIRTUAL_VIEW",
                                  ViewOriginalText="SELECT * FROM orders",
                                  ViewExpandedText="SELECT * FROM orders"))

    full = {t["Name"]: t for t in _all_tables(glue, db)}
    assert sorted(full) == ["customers", "orders", "recent_orders"], f"the database lists {sorted(full)!r}"
    assert all("StorageDescriptor" in t for t in full.values()), "a full listing omitted a storage descriptor"

    names_only = _all_tables(glue, db, AttributesToGet=["NAME"])
    assert sorted(t["Name"] for t in names_only) == sorted(full), (
        f"AttributesToGet=[NAME] listed {sorted(t['Name'] for t in names_only)!r}"
    )
    extra = sorted({k for t in names_only for k in ("StorageDescriptor", "TableType", "Description") if k in t})
    assert extra == [], f"AttributesToGet=[NAME] still returned {extra!r}"

    typed = {t["Name"]: t for t in _all_tables(glue, db, AttributesToGet=["NAME", "TABLE_TYPE"])}
    assert {n: t.get("TableType") for n, t in typed.items()} == {
        n: t["TableType"] for n, t in full.items()}, (
        f"AttributesToGet=[NAME, TABLE_TYPE] typed the tables {({n: t.get('TableType') for n, t in typed.items()})!r}"
    )
    assert not any("StorageDescriptor" in t for t in typed.values()), (
        "AttributesToGet=[NAME, TABLE_TYPE] still returned storage descriptors"
    )


def _all_tables(glue, db: str, **kwargs) -> list[dict]:
    """Every table GetTables lists for `db`, following NextToken."""
    out: list[dict] = []
    while True:
        resp = glue.get_tables(DatabaseName=db, **kwargs)
        out.extend(resp["TableList"])
        if not resp.get("NextToken"):
            return out
        kwargs["NextToken"] = resp["NextToken"]


def _sql_name(ctx, prefix: str) -> str:
    """A Glue identifier: lowercase, underscores only."""
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _table_input(name: str, location: str, *, description: str = "access logs", **extra) -> dict:
    """A small external table over `location`."""
    return {
        "Name": name,
        "Description": description,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "request_id", "Type": "string"}, {"Name": "status", "Type": "int"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": "\t"}},
        },
        **extra,
    }


def _database(ctx, name: str) -> str:
    glue = ctx.client("glue")
    glue.create_database(DatabaseInput={"Name": name}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=name), "EntityNotFoundException"))
    return name


def _table(ctx, database: str, table_input: dict) -> str:
    glue = ctx.client("glue")
    name = table_input["Name"].lower()
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=name),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput=table_input)
    return name


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
