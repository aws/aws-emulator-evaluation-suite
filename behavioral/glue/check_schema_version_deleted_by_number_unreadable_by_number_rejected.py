"""schema-version-deleted-by-number-unreadable-by-number-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schema-version-deleted-by-number-unreadable-by-number-rejected"
GROUP = "schema-version"
SERVICES = ["glue"]


def _record(*extra: str) -> str:
    """An Avro record of sensor readings with optional string fields ``extra``."""
    fields = [{"name": "sensor", "type": "string"}, {"name": "reading", "type": "double"}]
    fields += [{"name": f, "type": ["null", "string"], "default": None} for f in extra]
    return json.dumps(
        {"type": "record", "name": "Reading", "namespace": "org.example.telemetry",
         "fields": fields},
        separators=(",", ":"),
    )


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


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left() or cap_s
    return time.monotonic() + max(15.0, min(cap_s, left - 30.0))


def _settled(ctx, glue, version_id: str) -> dict:
    """Read a version by id until it leaves PENDING; it must settle AVAILABLE."""
    deadline = _deadline(ctx, 90.0)
    while True:
        got = glue.get_schema_version(SchemaVersionId=version_id)
        if got["Status"] != "PENDING":
            assert got["Status"] == "AVAILABLE", f"version settled as {got['Status']!r}"
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"version still PENDING; last read {got!r}")
        time.sleep(1.0)


def _refused_by_number(ctx, glue, sid: dict, number: int) -> tuple[str, str]:
    """Read version ``number`` until the read is refused; a live read may only be DELETING."""
    deadline = _deadline(ctx, 120.0)
    while True:
        try:
            got = glue.get_schema_version(
                SchemaId=sid, SchemaVersionNumber={"VersionNumber": number})
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert got["Status"] == "DELETING", (
            f"deleted version {number} read back with status {got['Status']!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted version {number} still readable: {got!r}")
        time.sleep(1.0)


def _listed_numbers(ctx, glue, sid: dict, want: set[int]) -> set[int]:
    """Poll ListSchemaVersions (every page) until its version numbers equal ``want``."""
    deadline = _deadline(ctx, 120.0)
    while True:
        numbers = {
            v["VersionNumber"]
            for page in glue.get_paginator("list_schema_versions").paginate(SchemaId=sid)
            for v in page["Schemas"]
        }
        if numbers == want:
            return numbers
        if time.monotonic() > deadline:
            raise AssertionError(f"ListSchemaVersions lists {sorted(numbers)!r}, want {sorted(want)!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """After DeleteSchemaVersions removes version 2, reading version 2 by number is refused and
    the listing drops it, while versions 1 and 3 still read back with their own definitions.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_DeleteSchemaVersions.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-svnum-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))

    schema = ctx.unique_name("sim2real-svnum-sch-")
    sid = {"RegistryName": registry, "SchemaName": schema}
    texts = {1: _record(), 2: _record("site"), 3: _record("site", "unit")}
    first = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="NONE", SchemaDefinition=texts[1], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_schema(SchemaId=sid), "EntityNotFoundException"))
    _settled(ctx, glue, first["SchemaVersionId"])
    for number in (2, 3):
        minted = glue.register_schema_version(SchemaId=sid, SchemaDefinition=texts[number])
        assert minted["VersionNumber"] == number, (
            f"definition {number} was registered as version {minted['VersionNumber']!r}"
        )
        _settled(ctx, glue, minted["SchemaVersionId"])

    live = glue.get_schema_version(SchemaId=sid, SchemaVersionNumber={"VersionNumber": 2})
    assert live["SchemaDefinition"] == texts[2], (
        f"live version 2 reads definition {live['SchemaDefinition']!r}"
    )

    result = glue.delete_schema_versions(SchemaId=sid, Versions="2")
    assert result["SchemaVersionErrors"] == [], (
        f"deleting version 2 reported errors {result['SchemaVersionErrors']!r}"
    )

    refused = _refused_by_number(ctx, glue, sid, 2)
    assert refused == (
        "EntityNotFoundException",
        f"Schema version is not found. RegistryName: {registry}, SchemaName: {schema}, "
        "SchemaArn: null, VersionNumber: 2, isLatestVersion: false",
    ), f"reading deleted version 2 by number gave {refused!r}"

    listed = _listed_numbers(ctx, glue, sid, {1, 3})
    assert listed == {1, 3}, f"listing after the delete holds {sorted(listed)!r}"

    for number in (1, 3):
        kept = glue.get_schema_version(
            SchemaId=sid, SchemaVersionNumber={"VersionNumber": number})
        assert (kept["VersionNumber"], kept["SchemaDefinition"]) == (number, texts[number]), (
            f"version {number} now reads as {kept['VersionNumber']!r} with "
            f"definition {kept['SchemaDefinition']!r}"
        )
    latest = glue.get_schema_version(SchemaId=sid, SchemaVersionNumber={"LatestVersion": True})
    assert latest["VersionNumber"] == 3, (
        f"the latest version after deleting 2 is {latest['VersionNumber']!r}, expected 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
