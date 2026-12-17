"""list-schemas-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-schemas-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["glue"]

# A well-formed token the service never issued; fixed, so the refusal message it echoes is too.
_FORGED_TOKEN = base64.b64encode(json.dumps({"offset": 1}).encode()).decode()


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListSchemas refuses a NextToken the service never issued, while the token it did issue
    resumes the same registry listing on its next schema.
    """
    glue = ctx.client("glue")
    registry = ctx.unique_name("sim2real-tokreg-")
    glue.create_registry(RegistryName=registry, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_registry(RegistryId={"RegistryName": registry}),
                             "EntityNotFoundException"))

    names = [f"{registry}-a", f"{registry}-b"]
    for name in names:
        glue.create_schema(
            RegistryId={"RegistryName": registry}, SchemaName=name, DataFormat="JSON",
            Compatibility="NONE", Tags={"sim2real": CHECK},
            SchemaDefinition=json.dumps({"type": "object",
                                         "properties": {"qty": {"type": "integer"}}}),
        )

        def _drop(n=name) -> None:
            glue.delete_schema(SchemaId={"RegistryName": registry, "SchemaName": n})
            _wait_schema_gone(glue, registry, n)

        ctx.on_cleanup(_teardown(_drop, "EntityNotFoundException"))

    first = glue.list_schemas(RegistryId={"RegistryName": registry}, MaxResults=1)
    issued = first.get("NextToken")
    assert len(first["Schemas"]) == 1 and issued, (
        f"page one with MaxResults=1 over two schemas should hold one schema and a token: {first!r}"
    )

    got = _refusal(lambda: glue.list_schemas(RegistryId={"RegistryName": registry},
                                             MaxResults=1, NextToken=_FORGED_TOKEN))
    expected = f"The provided value for pagination token is invalid, NextToken: {_FORGED_TOKEN}"
    assert got == ("InvalidInputException", expected), (
        f"an unissued NextToken was answered with {got!r}"
    )

    second = glue.list_schemas(RegistryId={"RegistryName": registry}, MaxResults=1,
                               NextToken=issued)
    seen = [s["SchemaName"] for s in first["Schemas"] + second["Schemas"]]
    assert sorted(seen) == sorted(names), (
        f"the issued token resumed the listing to {seen!r}, expected both of {sorted(names)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
