"""get-schema-version-returns-the-registered-definition-member-by-member."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-schema-version-returns-the-registered-definition-member-by-member"
GROUP = "relation"
SERVICES = ["glue"]

VERSION_ID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _avro(*fields: tuple[str, str, object]) -> str:
    """An Avro record definition with the given (name, type, default) fields."""
    body = []
    for name, kind, default in fields:
        field = {"name": name, "type": kind}
        if default is not None:
            field["default"] = default
        body.append(field)
    return json.dumps({"type": "record", "name": "Shipment", "namespace": "probe.logistics",
                       "fields": body})


def _settled(glue, version_id: str) -> dict:
    """GetSchemaVersion once the version leaves PENDING."""
    deadline = time.monotonic() + 90
    while True:
        got = glue.get_schema_version(SchemaVersionId=version_id)
        if got["Status"] != "PENDING":
            return got
        if time.monotonic() > deadline:
            raise AssertionError("the registered schema version stayed PENDING for 90 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A version added by RegisterSchemaVersion reads back through GetSchemaVersion, by id and by
    number, with the exact definition, its number, the schema's ARN and data format, while
    version 1 keeps its own definition.
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-reg-rel-")
    glue.create_registry(RegistryName=registry, Description="schema version relation probe",
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))

    schema = ctx.unique_name("sim2real-sch-rel-")
    first = _avro(("tracking", "string", None), ("weight_kg", "double", None))
    created = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="BACKWARD", SchemaDefinition=first, Tags={"sim2real": CHECK},
    )
    schema_id = {"RegistryName": registry, "SchemaName": schema}
    ctx.on_cleanup(_teardown(lambda: glue.delete_schema(SchemaId=schema_id),
                             "EntityNotFoundException"))
    schema_arn = created["SchemaArn"]
    arn_shape = re.compile(rf"arn:aws[a-z-]*:glue:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                           rf":schema/{re.escape(registry)}/{re.escape(schema)}")
    assert arn_shape.fullmatch(schema_arn), (
        "CreateSchema SchemaArn is not a glue schema ARN of this Region, account, registry and name"
    )

    second = _avro(("tracking", "string", None), ("weight_kg", "double", None),
                   ("carrier", "string", "unassigned"))
    reg = glue.register_schema_version(SchemaId=schema_id, SchemaDefinition=second)
    version_id = reg["SchemaVersionId"]
    assert VERSION_ID.fullmatch(version_id), (
        f"RegisterSchemaVersion SchemaVersionId is not a UUID ({len(version_id)} chars)"
    )
    assert reg["VersionNumber"] == 2, f"RegisterSchemaVersion numbered the version {reg['VersionNumber']!r}"

    by_id = _settled(glue, version_id)
    assert by_id["Status"] == "AVAILABLE", f"a backward-compatible version settled as {by_id['Status']!r}"
    assert by_id["SchemaDefinition"] == second, (
        f"GetSchemaVersion definition differs from the registered one: {by_id['SchemaDefinition']!r}"
    )
    assert by_id["SchemaVersionId"] == version_id, "GetSchemaVersion answered for another version id"
    assert by_id["VersionNumber"] == 2, f"GetSchemaVersion VersionNumber is {by_id['VersionNumber']!r}"
    assert by_id["DataFormat"] == "AVRO", f"GetSchemaVersion DataFormat is {by_id['DataFormat']!r}"
    assert by_id["SchemaArn"] == schema_arn, "GetSchemaVersion SchemaArn is not the schema's ARN"

    by_number = glue.get_schema_version(SchemaId=schema_id,
                                        SchemaVersionNumber={"VersionNumber": 2})
    assert by_number["SchemaVersionId"] == version_id, (
        "version number 2 resolved to a different SchemaVersionId than the registered one"
    )
    assert by_number["SchemaDefinition"] == second, "version number 2 carries another definition"
    assert by_number["VersionNumber"] == 2, (
        f"the read by number 2 answered VersionNumber {by_number['VersionNumber']!r}"
    )
    assert by_number["SchemaArn"] == schema_arn, "the read by number names another schema ARN"
    assert by_number["DataFormat"] == "AVRO", (
        f"the read by number answered DataFormat {by_number['DataFormat']!r}"
    )

    v1 = glue.get_schema_version(SchemaId=schema_id, SchemaVersionNumber={"VersionNumber": 1})
    assert v1["SchemaDefinition"] == first, (
        f"version 1 definition changed after a second version was added: {v1['SchemaDefinition']!r}"
    )
    assert v1["SchemaVersionId"] != version_id, "versions 1 and 2 share a SchemaVersionId"
    assert v1["VersionNumber"] == 1, f"the read of version 1 answered VersionNumber {v1['VersionNumber']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
