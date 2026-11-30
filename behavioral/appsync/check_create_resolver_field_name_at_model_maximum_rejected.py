"""create-resolver-field-name-at-model-maximum-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-field-name-at-model-maximum-rejected"
GROUP = "resolvers"
SERVICES = ["appsync"]

# A field name at the 65536-character length the model declares for fieldName.
_WIDE_FIELD = "w" + "z" * 65535
_TEMPLATES = {
    "requestMappingTemplate": '{"version": "2018-05-29", "payload": "ok"}',
    "responseMappingTemplate": "$util.toJson($ctx.result)",
}


def _gone_ok(undo):
    """Cleanup calling ``undo``; only NotFoundException means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError instead."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    field = made.get("resolver", {}).get("fieldName", "")
    raise AssertionError(f"the resolver was created, on a field name of {len(field)} characters")


def _schema_ready(appsync, api_id: str) -> dict:
    """The schema creation status once it has left PROCESSING (bounded: 20 reads, 2 s apart)."""
    for _ in range(20):
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] != "PROCESSING":
            return status
        time.sleep(2)
    raise AssertionError(f"schema creation still PROCESSING after 40 s: {status!r}")


def _resolved_fields(appsync, api_id: str) -> list[str]:
    fields: list[str] = []
    pages = appsync.get_paginator("list_resolvers").paginate(apiId=api_id, typeName="Query")
    for page in pages:
        fields.extend(r["fieldName"] for r in page["resolvers"])
    return fields


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResolver refuses an empty fieldName and one of 65536 characters, even when the schema
    declares that field, and attaches nothing; a one-character field takes a resolver.
    """
    appsync = ctx.client("appsync")
    # The SDK refuses an empty fieldName before sending it; the service's own answer is graded.
    unchecked = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-field-len-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    # Deleting the API also removes any resolver a refused call would have attached.
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    appsync.create_data_source(apiId=api_id, name="constant", type="NONE")
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name="constant")))

    sdl = f"type Query {{\n  q: String\n  {_WIDE_FIELD}: String\n}}\n"
    appsync.start_schema_creation(apiId=api_id, definition=sdl.encode())
    status = _schema_ready(appsync, api_id)
    assert status["status"] == "SUCCESS", (
        f"the schema with a {len(_WIDE_FIELD)}-character field did not build: {status!r}"
    )

    got = _refusal(
        lambda: appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=_WIDE_FIELD,
            dataSourceName="constant", **_TEMPLATES,
        )
    )
    expected = (
        "BadRequestException",
        "The field name name is invalid. Please refer to the documentation for more details.",
    )
    assert got == expected, f"a {len(_WIDE_FIELD)}-character fieldName: expected {expected!r}, got {got!r}"

    got = _refusal(
        lambda: unchecked.create_resolver(
            apiId=api_id, typeName="Query", fieldName="", dataSourceName="constant", **_TEMPLATES
        )
    )
    expected = ("BadRequestException", "Field name not specified.")
    assert got == expected, f"an empty fieldName: expected {expected!r}, got {got!r}"

    made = appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="q", dataSourceName="constant", **_TEMPLATES
    )["resolver"]
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="q"))
    )
    assert made["fieldName"] == "q", f"the resolver was attached to {made['fieldName']!r}, not 'q'"

    fields = _resolved_fields(appsync, api_id)
    assert fields == ["q"], (
        f"ListResolvers on Query returned {len(fields)} resolver(s) with field-name lengths "
        f"{[len(f) for f in fields]!r}; expected only the one-character field"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
