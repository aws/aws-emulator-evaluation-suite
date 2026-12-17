"""delete-schema-versions-range-over-25-versions-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-schema-versions-range-over-25-versions-rejected"
GROUP = "schema-version"
SERVICES = ["glue"]


def _definition(n: int) -> str:
    """An Avro record carrying ``n`` optional integer fields."""
    return json.dumps({
        "type": "record",
        "name": "Meter",
        "namespace": "com.example.utility",
        "fields": [{"name": "reading", "type": "long"}]
        + [{"name": f"tier{i}", "type": ["null", "int"], "default": None} for i in range(n)],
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


def _status(glue, version_id: str) -> str:
    """The version's status, or the refusal code when it can no longer be read."""
    try:
        return glue.get_schema_version(SchemaVersionId=version_id)["Status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"]


def _until(glue, version_id: str, want: str, passing: tuple[str, ...], budget_s: float = 90.0):
    """Poll a version until its status is ``want``, passing only through ``passing``."""
    deadline = time.monotonic() + budget_s
    while True:
        now = _status(glue, version_id)
        if now == want:
            return
        assert now in passing, f"version reached {now!r} while waiting for {want!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"version still {now!r} after {budget_s}s, wanted {want!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DeleteSchemaVersions range spanning 26 versions is refused and deletes nothing, while
    the 25-version range from the same start deletes the versions it covers.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/schema-registry-gs7.html
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-dsvl-reg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_drop(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                         "EntityNotFoundException"))

    schema = ctx.unique_name("sim2real-dsvl-sch-")
    sid = {"RegistryName": registry, "SchemaName": schema}
    created = glue.create_schema(
        RegistryId={"RegistryName": registry}, SchemaName=schema, DataFormat="AVRO",
        Compatibility="NONE", SchemaDefinition=_definition(0), Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_drop(lambda: glue.delete_schema(SchemaId=sid), "EntityNotFoundException"))
    ids = [created["SchemaVersionId"]]
    _until(glue, ids[0], "AVAILABLE", ("PENDING",))
    for n in (1, 2):
        reg = glue.register_schema_version(SchemaId=sid, SchemaDefinition=_definition(n))
        ids.append(reg["SchemaVersionId"])
        _until(glue, ids[-1], "AVAILABLE", ("PENDING",))

    refused = _refusal(lambda: glue.delete_schema_versions(SchemaId=sid, Versions="2-27"))
    assert refused == ("InvalidInputException", "Can only delete upto 25 Versions."), (
        f"deleting the 26-version range 2-27 gave {refused!r}"
    )
    for number, vid in ((2, ids[1]), (3, ids[2])):
        kept = _status(glue, vid)
        assert kept == "AVAILABLE", f"version {number} is {kept!r} after the refused range delete"

    accepted = glue.delete_schema_versions(SchemaId=sid, Versions="2-26")
    missing = {e["VersionNumber"]: (e["ErrorDetails"]["ErrorCode"], e["ErrorDetails"]["ErrorMessage"])
               for e in accepted["SchemaVersionErrors"]}
    assert sorted(missing) == list(range(4, 27)), (
        f"the 2-26 delete reported errors for versions {sorted(missing)!r}, expected 4 through 26"
    )
    odd = {n: e for n, e in missing.items()
           if e != ("ResourceNotFoundException", "Version number not found")}
    assert odd == {}, f"never-registered versions reported other errors: {odd!r}"
    for vid in ids[1:]:
        _until(glue, vid, "EntityNotFoundException", ("AVAILABLE", "DELETING"))
    first = glue.get_schema_version(SchemaVersionId=ids[0])
    assert (first["VersionNumber"], first["Status"]) == (1, "AVAILABLE"), (
        f"version 1 read back as {(first['VersionNumber'], first['Status'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
