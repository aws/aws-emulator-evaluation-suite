"""list-schemas-small-pages-union-matches-unpaged."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-small-pages-union-matches-unpaged"
GROUP = "pagination"
SERVICES = ["schemas"]

_PAGE = 2
_COUNT = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _document(event: str) -> str:
    return json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": event, "version": "1.0.0"},
            "paths": {},
            "components": {
                "schemas": {event: {"type": "object", "properties": {"sku": {"type": "string"}}}}
            },
        }
    )


def _walk(schemas, registry: str, limit: int | None) -> list[list[str]]:
    """Every page of ListSchemas for ``registry``, as lists of schema names."""
    pages, token = [], None
    while True:
        kwargs = {"RegistryName": registry}
        if limit is not None:
            kwargs["Limit"] = limit
        if token:
            kwargs["NextToken"] = token
        resp = schemas.list_schemas(**kwargs)
        pages.append([s["SchemaName"] for s in resp.get("Schemas", [])])
        token = resp.get("NextToken")
        if not token:
            return pages


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListSchemas paged two at a time yields full pages of two and a last page of one whose union
    is exactly the unpaged listing of the registry, with no schema on two pages.
    """
    schemas = ctx.client("schemas")
    registry = ctx.unique_name("sim2real-lspage-")
    schemas.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda r=registry: schemas.delete_registry(RegistryName=r), "NotFoundException")
    )

    created = set()
    for i in range(_COUNT):
        name = f"Shipment{i}Dispatched"
        schemas.create_schema(
            RegistryName=registry, SchemaName=name, Type="OpenApi3",
            Content=_document(name), Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(
                lambda r=registry, n=name: schemas.delete_schema(RegistryName=r, SchemaName=n),
                "NotFoundException",
            )
        )
        created.add(name)

    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        unpaged = [n for page in _walk(schemas, registry, None) for n in page]
        if set(unpaged) == created or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert set(unpaged) == created, f"the unpaged listing settled on {sorted(unpaged)!r}"
    assert len(unpaged) == len(set(unpaged)), f"the unpaged listing repeats a name: {unpaged!r}"

    pages = _walk(schemas, registry, _PAGE)
    oversized = [p for p in pages if len(p) > _PAGE]
    assert not oversized, f"Limit={_PAGE} returned pages larger than the limit: {oversized!r}"
    short = [p for p in pages[:-1] if len(p) != _PAGE]
    assert not short, f"Limit={_PAGE} returned a short page before the last one: {pages!r}"
    assert len(pages) == -(-_COUNT // _PAGE), (
        f"{_COUNT} schemas at Limit={_PAGE} took {len(pages)} pages: {pages!r}"
    )
    joined = [n for page in pages for n in page]
    repeated = sorted({n for n in joined if joined.count(n) > 1})
    assert not repeated, f"schemas listed on more than one page: {repeated!r} in {pages!r}"
    assert set(joined) == set(unpaged), (
        f"the pages joined to {sorted(joined)!r}, the unpaged listing is {sorted(unpaged)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
