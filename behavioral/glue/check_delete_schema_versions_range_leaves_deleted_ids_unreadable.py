"""delete-schema-versions-range-leaves-deleted-ids-unreadable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schema-versions-range-leaves-deleted-ids-unreadable"
GROUP = "schema-version"
SERVICES = ["glue"]


def _avro(*fields: str) -> str:
    """An Avro record whose optional string fields are ``fields``."""
    return json.dumps({
        "type": "record",
        "name": "Shipment",
        "namespace": "com.example.logistics",
        "fields": [{"name": "parcel", "type": "string"}]
        + [{"name": f, "type": ["null", "string"], "default": None} for f in fields],
    }, separators=(",", ":"))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _drop(fn, *gone: str):
    """Cleanup that runs ``fn`` and tolerates only the resource's own not-found codes."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return undo


def _available(glue, version_id: str, budget_s: float = 60.0) -> dict:
    """Poll a version by id until it is AVAILABLE; raise on any other terminal state."""
    deadline = time.monotonic() + budget_s
    while True:
        got = glue.get_schema_version(SchemaVersionId=version_id)
        if got["Status"] == "AVAILABLE":
            return got
        assert got["Status"] == "PENDING", f"version reached status {got['Status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"version still {got['Status']!r} after {budget_s}s")
        time.sleep(1)


def _gone(glue, version_id: str, budget_s: float = 90.0) -> tuple[str, str]:
    """Poll a version by id until reading it is refused; return that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = glue.get_schema_version(SchemaVersionId=version_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert got["Status"] == "DELETING", f"deleted version read back as {got['Status']!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted version still readable after {budget_s}s: {got!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting the range 2-3 of a four-version schema makes both versions unreadable by id and
    refuses metadata on version 3 that it accepted while live; versions 1 and 4 stay intact.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_DeleteSchemaVersions.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-dsvr-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                         "EntityNotFoundException"))

    schema = ctx.unique_name("sim2real-dsvr-sch-")
    sid = {"RegistryName": registry, "SchemaName": schema}
    definitions = {1: _avro(), 2: _avro("carrier"), 3: _avro("carrier", "depot"),
                   4: _avro("carrier", "depot", "eta")}
    created = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="NONE", SchemaDefinition=definitions[1], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_drop(lambda: glue.delete_schema(SchemaId=sid), "EntityNotFoundException"))

    ids = {1: created["SchemaVersionId"]}
    _available(glue, ids[1])
    for number in (2, 3, 4):
        reg = glue.register_schema_version(SchemaId=sid, SchemaDefinition=definitions[number])
        assert reg["VersionNumber"] == number, (
            f"registering definition {number} minted version {reg['VersionNumber']!r}"
        )
        ids[number] = reg["SchemaVersionId"]
        _available(glue, ids[number])

    stamp = {"MetadataKey": "stage", "MetadataValue": "x"}
    put = glue.put_schema_version_metadata(SchemaVersionId=ids[3], MetadataKeyValue=stamp)
    assert put["SchemaVersionId"] == ids[3], "metadata landed on a version id other than 3's"
    held = glue.query_schema_version_metadata(SchemaVersionId=ids[3])["MetadataInfoMap"]
    assert {k: v["MetadataValue"] for k, v in held.items()} == {"stage": "x"}, (
        f"live version 3 reads back metadata keys {sorted(held)!r}, expected ['stage']"
    )

    deleted = glue.delete_schema_versions(SchemaId=sid, Versions="2-3")
    assert deleted["SchemaVersionErrors"] == [], (
        f"deleting the range 2-3 reported errors {deleted['SchemaVersionErrors']!r}"
    )

    for number in (2, 3):
        refused = _gone(glue, ids[number])
        assert refused == ("EntityNotFoundException", "Schema is not found"), (
            f"reading deleted version {number} by id gave {refused!r}"
        )

    tagged = _refusal(lambda: glue.put_schema_version_metadata(
        SchemaVersionId=ids[3], MetadataKeyValue=stamp,
    ))
    assert tagged == (
        "EntityNotFoundException", f"Schema version is not found. SchemaVersionId: {ids[3]}"
    ), (
        f"adding metadata to deleted version 3 gave code {tagged[0]!r}, message {tagged[1][:60]!r}"
    )

    for number in (1, 4):
        kept = _available(glue, ids[number])
        assert kept["VersionNumber"] == number, (
            f"version id of {number} now reads as version {kept['VersionNumber']!r}"
        )
        assert kept["SchemaDefinition"] == definitions[number], (
            f"version {number} definition changed to {kept['SchemaDefinition']!r}"
        )

    latest = glue.get_schema_version(SchemaId=sid, SchemaVersionNumber={"LatestVersion": True})
    assert latest["SchemaVersionId"] == ids[4], (
        f"latest version is number {latest['VersionNumber']!r}, expected 4 to stay latest"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
