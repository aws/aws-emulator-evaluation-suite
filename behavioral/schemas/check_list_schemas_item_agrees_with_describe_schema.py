"""list-schemas-item-agrees-with-describe-schema."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-item-agrees-with-describe-schema"
GROUP = "relation"
SERVICES = ["schemas"]

_FIELDS = ("LastModified", "SchemaArn", "SchemaName", "Tags")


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


def _openapi(*fields: str) -> str:
    props = {f: {"type": "integer"} for f in fields}
    return json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": "MeterRead", "version": "1.0.0"},
            "paths": {},
            "components": {"schemas": {"MeterRead": {"type": "object", "properties": props}}},
        }
    )


def _summary(schemas, registry: str, name: str):
    """The ListSchemas summary for ``name`` in ``registry``, following every page, or None."""
    for page in schemas.get_paginator("list_schemas").paginate(RegistryName=registry):
        for item in page.get("Schemas", []):
            if item.get("SchemaName") == name:
                return item
    return None


def _converged(ctx, schemas, registry: str, name: str, versions: int):
    """Poll until the summary shows ``versions`` versions and agrees with DescribeSchema."""
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        item = _summary(schemas, registry, name)
        described = schemas.describe_schema(RegistryName=registry, SchemaName=name)
        if (
            item is not None
            and item.get("VersionCount") == versions
            and all(item.get(f) == described.get(f) for f in _FIELDS)
        ):
            return item, described
        if time.monotonic() > deadline:
            return item, described
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A schema's ListSchemas summary and its DescribeSchema output agree on LastModified, ARN,
    name and Tags, for the first version and again after an update adds a second.
    """
    schemas = ctx.client("schemas")
    registry = ctx.unique_name("sim2real-lsdesc-")
    schemas.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda r=registry: schemas.delete_registry(RegistryName=r), "NotFoundException")
    )

    name = "MeterRead"
    labels = {"sim2real": CHECK, "feed": "utility"}
    made = schemas.create_schema(
        RegistryName=registry, SchemaName=name, Type="OpenApi3",
        Content=_openapi("kwh"), Tags=labels,
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=registry: schemas.delete_schema(RegistryName=r, SchemaName=name),
            "NotFoundException",
        )
    )
    schema_form = (
        rf"arn:aws[a-z-]*:schemas:{re.escape(ctx.region)}:{ctx.account}:"
        rf"schema/{re.escape(registry)}/{name}"
    )
    assert re.fullmatch(schema_form, made["SchemaArn"]), (
        f"CreateSchema returned ARN {made['SchemaArn']!r}, not schema/<registry>/{name}"
    )

    item, described = _converged(ctx, schemas, registry, name, 1)
    assert item is not None, "ListSchemas never listed the schema just created"
    assert item.get("VersionCount") == 1, f"listed VersionCount {item.get('VersionCount')!r} after the create"
    assert described["SchemaVersion"] == "1", (
        f"DescribeSchema of the new schema read version {described['SchemaVersion']!r}, not '1'"
    )
    for field in _FIELDS:
        assert item.get(field) == described.get(field), (
            f"version 1, {field}: ListSchemas gave {item.get(field)!r}, "
            f"DescribeSchema gave {described.get(field)!r}"
        )
    assert item["SchemaArn"] == made["SchemaArn"], (
        f"listed SchemaArn {item['SchemaArn']!r} differs from the create's ARN"
    )
    assert item["Tags"] == labels, f"listed Tags {item.get('Tags')!r}, created with {labels!r}"
    first_modified = item["LastModified"]

    updated = schemas.update_schema(
        RegistryName=registry, SchemaName=name, Type="OpenApi3", Content=_openapi("kwh", "peak")
    )
    assert updated["SchemaVersion"] == "2", f"UpdateSchema gave version {updated['SchemaVersion']!r}"

    item, described = _converged(ctx, schemas, registry, name, 2)
    assert item is not None, "the updated schema dropped out of ListSchemas"
    assert item.get("VersionCount") == 2, f"listed VersionCount {item.get('VersionCount')!r} after the update"
    for field in _FIELDS:
        assert item.get(field) == described.get(field), (
            f"version 2, {field}: ListSchemas gave {item.get(field)!r}, "
            f"DescribeSchema gave {described.get(field)!r}"
        )
    assert described["SchemaVersion"] == "2", (
        f"DescribeSchema without a version read {described['SchemaVersion']!r}, not the latest '2'"
    )
    assert item["LastModified"] >= first_modified, (
        f"LastModified went from {first_modified!r} back to {item['LastModified']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
