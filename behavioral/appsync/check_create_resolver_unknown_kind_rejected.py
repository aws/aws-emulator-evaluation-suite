"""create-resolver-unknown-kind-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-unknown-kind-rejected"
GROUP = "resolver"
SERVICES = ["appsync"]

_SDL = b"type Query {\n  echo: String\n}\n"
_JS = (
    "export function request(ctx) { return { payload: 'unit-kind' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_JS_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _gone_ok(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _schema_ready(appsync, api_id: str, budget_s: float = 120.0) -> None:
    """Poll the schema build to SUCCESS; a FAILED build or the budget running out fails."""
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema build failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResolver refuses a kind outside UNIT and PIPELINE and attaches nothing to the field;
    the same resolver with kind UNIT is then created and read back as UNIT.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-kind-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL)
    _schema_ready(appsync, api_id)

    source = "kindless"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(lambda: _gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name=source)))

    resolver = {
        "apiId": api_id, "typeName": "Query", "fieldName": "echo",
        "dataSourceName": source, "runtime": _JS_RUNTIME, "code": _JS,
    }
    refused = _refusal(lambda: appsync.create_resolver(kind="BATCH", **resolver))
    assert refused == ("BadRequestException", "Invalid Resolver kind."), (
        f"kind BATCH was refused with {refused!r}"
    )

    missing = _refusal(
        lambda: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="echo")
    )
    assert missing == ("NotFoundException", "No resolver found."), (
        f"after the refusal GetResolver answered {missing!r}"
    )

    made = appsync.create_resolver(kind="UNIT", **resolver)["resolver"]
    ctx.on_cleanup(lambda: _gone_ok(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="echo")
    ))
    assert made["kind"] == "UNIT", f"CreateResolver with kind UNIT returned kind {made['kind']!r}"

    read = appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="echo")["resolver"]
    assert (read["kind"], read["dataSourceName"]) == ("UNIT", source), (
        f"GetResolver returned kind {read.get('kind')!r} on source {read.get('dataSourceName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
