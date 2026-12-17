"""list-schemas-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["glue"]

_SCHEMA_COUNT = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _avro(record: str) -> str:
    return json.dumps({"type": "record", "name": record,
                       "fields": [{"name": "sku", "type": "string"}]})


def _walk(glue, registry: str, page_size: int | None) -> list[list[str]]:
    """Every page of ListSchemas for one registry, as lists of schema names."""
    pages: list[list[str]] = []
    kwargs: dict = {"RegistryId": {"RegistryName": registry}}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    while True:
        resp = glue.list_schemas(**kwargs)
        pages.append([s["SchemaName"] for s in resp["Schemas"]])
        token = resp.get("NextToken")
        if not token:
            return pages
        assert len(pages) < 20, f"ListSchemas kept issuing tokens past 20 pages: {pages!r}"
        kwargs["NextToken"] = token


def _wait_schema_gone(glue, registry: str, schema: str) -> None:
    """Poll until a deleted schema no longer resolves, so its registry can then be deleted."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            glue.get_schema(SchemaId={"RegistryName": registry, "SchemaName": schema})
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"schema {schema!r} still resolves 60 s after its delete")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSchemas paged one schema at a time yields every schema of the registry exactly once,
    and the pages joined in order equal the list read with the default page size.
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-pgreg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))

    created = []
    for i in range(_SCHEMA_COUNT):
        schema = f"{registry}-s{i}"
        glue.create_schema(RegistryId={"RegistryName": registry}, SchemaName=schema,
                           DataFormat="AVRO", Compatibility="NONE",
                           SchemaDefinition=_avro(f"Item{i}"), Tags={"sim2real": CHECK})

        def _drop(name=schema) -> None:
            glue.delete_schema(SchemaId={"RegistryName": registry, "SchemaName": name})
            _wait_schema_gone(glue, registry, name)

        ctx.on_cleanup(_teardown(_drop, "EntityNotFoundException"))
        created.append(schema)

    unpaged = [n for page in _walk(glue, registry, None) for n in page]
    assert sorted(unpaged) == sorted(created), (
        f"the default-size listing of the registry held {sorted(unpaged)!r}, "
        f"expected exactly {sorted(created)!r}"
    )

    pages = _walk(glue, registry, 1)
    oversized = [p for p in pages if len(p) > 1]
    assert oversized == [], f"pages larger than MaxResults=1 came back: {oversized!r}"
    paged = [n for page in pages for n in page]
    assert len(paged) == len(set(paged)), f"a schema appeared on two pages: {paged!r}"
    assert len([p for p in pages if p]) == _SCHEMA_COUNT, (
        f"expected {_SCHEMA_COUNT} non-empty pages of one schema, got pages {pages!r}"
    )
    assert paged == unpaged, (
        f"pages joined in order gave {paged!r}, the default-size listing gave {unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
