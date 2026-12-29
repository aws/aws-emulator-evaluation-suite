"""code-binding-for-an-earlier-version-is-built-from-that-version."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-binding-for-an-earlier-version-is-built-from-that-version"
GROUP = "versioning"
SERVICES = ["schemas"]

_LANGUAGE = "Python36"
_ROOT = "Shipment"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {out!r}")


def _document(field: str) -> str:
    """An OpenAPI 3 schema whose one object carries the single property ``field``."""
    return json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": _ROOT, "version": "1.0.0"},
            "paths": {},
            "components": {
                "schemas": {
                    _ROOT: {"type": "object", "properties": {field: {"type": "string"}}}
                }
            },
        }
    )


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutCodeBinding with SchemaVersion 1 on a two-version schema builds version 1: DescribeCodeBinding
    reports that version, the zip holds only version 1's property, and version 2 has no binding.
    """
    schemas = ctx.client("schemas")
    registry = ctx.unique_name("sim2real-cbver-")
    schema = ctx.unique_name("sim2real-cbver-sch-")

    schemas.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: schemas.delete_registry(RegistryName=registry), "NotFoundException")
    )
    v1 = schemas.create_schema(
        RegistryName=registry,
        SchemaName=schema,
        Type="OpenApi3",
        Content=_document("tracking"),
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: schemas.delete_schema(RegistryName=registry, SchemaName=schema),
            "NotFoundException",
        )
    )
    v2 = schemas.update_schema(
        RegistryName=registry, SchemaName=schema, Type="OpenApi3", Content=_document("carrier")
    )
    assert (v1["SchemaVersion"], v2["SchemaVersion"]) == ("1", "2"), (
        f"versions were {v1['SchemaVersion']!r} then {v2['SchemaVersion']!r}"
    )

    put = schemas.put_code_binding(
        RegistryName=registry, SchemaName=schema, Language=_LANGUAGE, SchemaVersion="1"
    )
    assert put["SchemaVersion"] == "1", f"PutCodeBinding answered for version {put['SchemaVersion']!r}"

    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            binding = schemas.describe_code_binding(
                RegistryName=registry, SchemaName=schema, Language=_LANGUAGE, SchemaVersion="1"
            )
        except ClientError as exc:
            # A binding just requested may not be visible to the first read yet.
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            binding = {"Status": "NOT_VISIBLE"}
        if binding["Status"] not in ("CREATE_IN_PROGRESS", "NOT_VISIBLE"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the binding was still {binding['Status']!r} after {budget}s")
        time.sleep(2)
    assert (binding["Status"], binding["SchemaVersion"]) == ("CREATE_COMPLETE", "1"), (
        f"DescribeCodeBinding for version 1 settled at {binding['Status']!r} "
        f"for version {binding['SchemaVersion']!r}"
    )

    body = schemas.get_code_binding_source(
        RegistryName=registry, SchemaName=schema, Language=_LANGUAGE, SchemaVersion="1"
    )["Body"].read()
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        text = "\n".join(
            archive.read(n).decode("utf-8", "replace")
            for n in archive.namelist()
            if n.endswith(".py")
        )
    assert "tracking" in text, "the version 1 binding names no 'tracking' property"
    assert "carrier" not in text, "the version 1 binding holds version 2's 'carrier' property"

    unbuilt = _refusal(
        lambda: schemas.describe_code_binding(
            RegistryName=registry, SchemaName=schema, Language=_LANGUAGE, SchemaVersion="2"
        )
    )
    assert unbuilt == (
        "NotFoundException",
        f"Code bindings for schema with name {schema} and version 2 language {_LANGUAGE} not found.",
    ), f"DescribeCodeBinding for the unbuilt version 2 gave {unbuilt!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
