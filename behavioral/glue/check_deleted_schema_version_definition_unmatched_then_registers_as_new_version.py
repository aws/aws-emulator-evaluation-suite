"""deleted-schema-version-definition-unmatched-then-registers-as-new-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-schema-version-definition-unmatched-then-registers-as-new-version"
GROUP = "schema-version"
SERVICES = ["glue"]


def _shape(*optional: str) -> str:
    """An Avro invoice record carrying the optional string fields ``optional``."""
    body = {
        "type": "record", "name": "Invoice", "namespace": "net.example.billing",
        "fields": [{"name": "invoice_no", "type": "long"}]
        + [{"name": f, "type": ["null", "string"], "default": None} for f in optional],
    }
    return json.dumps(body, separators=(",", ":"))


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


def _limit(ctx, cap_s: float) -> float:
    left = ctx.time_left() or cap_s
    return time.monotonic() + max(15.0, min(cap_s, left - 30.0))


def _available(ctx, glue, version_id: str) -> None:
    """Wait for a version to leave PENDING; it must settle AVAILABLE."""
    deadline = _limit(ctx, 90.0)
    while True:
        status = glue.get_schema_version(SchemaVersionId=version_id)["Status"]
        if status != "PENDING":
            assert status == "AVAILABLE", f"version settled as {status!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError("version still PENDING")
        time.sleep(1.0)


def _match_refused(ctx, glue, sid: dict, text: str) -> tuple[str, str]:
    """Look a definition up until the lookup is refused, returning that refusal."""
    deadline = _limit(ctx, 120.0)
    while True:
        try:
            got = glue.get_schema_by_definition(SchemaId=sid, SchemaDefinition=text)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted definition still matches: {got!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Once version 2 is deleted, GetSchemaByDefinition no longer matches its definition, and
    registering that definition again mints version 4 under a new id instead of reviving 2.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_RegisterSchemaVersion.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-sdrev-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))
    schema = ctx.unique_name("sim2real-sdrev-sch-")
    sid = {"RegistryName": registry, "SchemaName": schema}
    texts = {1: _shape(), 2: _shape("payer"), 3: _shape("payer", "currency")}
    made = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="NONE", SchemaDefinition=texts[1], Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_schema(SchemaId=sid), "EntityNotFoundException"))
    ids = {1: made["SchemaVersionId"]}
    _available(ctx, glue, ids[1])
    for n in (2, 3):
        ids[n] = glue.register_schema_version(SchemaId=sid, SchemaDefinition=texts[n])[
            "SchemaVersionId"]
        _available(ctx, glue, ids[n])

    matched = glue.get_schema_by_definition(SchemaId=sid, SchemaDefinition=texts[2])
    assert matched["SchemaVersionId"] == ids[2], "the live definition matched another version id"
    repeat = glue.register_schema_version(SchemaId=sid, SchemaDefinition=texts[3])
    assert (repeat["SchemaVersionId"], repeat["VersionNumber"]) == (ids[3], 3), (
        f"re-registering live version 3's definition gave version {repeat['VersionNumber']!r}"
        f" under {'the same' if repeat['SchemaVersionId'] == ids[3] else 'a new'} id"
    )

    dropped = glue.delete_schema_versions(SchemaId=sid, Versions="2")
    assert dropped["SchemaVersionErrors"] == [], (
        f"deleting version 2 reported {dropped['SchemaVersionErrors']!r}"
    )
    refused = _match_refused(ctx, glue, sid, texts[2])
    assert refused == ("EntityNotFoundException", "Schema version is not found."), (
        f"looking up the deleted definition gave {refused!r}"
    )

    revived = glue.register_schema_version(SchemaId=sid, SchemaDefinition=texts[2])
    assert revived["VersionNumber"] == 4, (
        f"registering the deleted definition again minted version {revived['VersionNumber']!r}"
    )
    assert revived["SchemaVersionId"] not in ids.values(), (
        "registering the deleted definition again reused an earlier version id"
    )
    _available(ctx, glue, revived["SchemaVersionId"])
    now = glue.get_schema_by_definition(SchemaId=sid, SchemaDefinition=texts[2])
    assert now["SchemaVersionId"] == revived["SchemaVersionId"], (
        "the definition now matches a version id other than the newly minted one"
    )
    latest = glue.get_schema_version(SchemaId=sid, SchemaVersionNumber={"LatestVersion": True})
    assert (latest["VersionNumber"], latest["SchemaDefinition"]) == (4, texts[2]), (
        f"latest is version {latest['VersionNumber']!r} with {latest['SchemaDefinition']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
