"""delete-function-pattern-violating-function-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-function-pattern-violating-function-id-rejected"
GROUP = "function-id-validation"
SERVICES = ["appsync"]

_PASSTHROUGH_JS = (
    "export function request(ctx) { return { payload: ctx.args }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _function_ids(appsync, api_id: str) -> set[str]:
    ids: set[str] = set()
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        ids.update(f["functionId"] for f in page["functions"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFunction refuses a functionId that starts with a digit as an unknown function and the
    real function survives; deleting by its own id then succeeds and the function is gone.
    """
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-fnid-")
    api = appsync.create_graphql_api(
        name=api_name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    ds_name = ctx.unique_name("sim2real_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=ds_name, type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=ds_name), "NotFoundException"
        )
    )

    fn = appsync.create_function(
        apiId=api_id,
        name=ctx.unique_name("sim2real_fn_").replace("-", "_"),
        dataSourceName=ds_name,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_PASSTHROUGH_JS,
    )["functionConfiguration"]
    function_id = fn["functionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_function(apiId=api_id, functionId=function_id),
            "NotFoundException",
        )
    )

    bad_id = "9" + function_id
    got = _refusal(lambda: appsync.delete_function(apiId=api_id, functionId=bad_id))
    assert got == ("NotFoundException", "Function not found."), (
        f"DeleteFunction with a digit-led functionId answered {got!r}"
    )

    still = appsync.get_function(apiId=api_id, functionId=function_id)["functionConfiguration"]
    assert still["functionId"] == function_id, (
        f"GetFunction after the refused delete returned functionId {still['functionId']!r}"
    )
    listed = _function_ids(appsync, api_id)
    assert function_id in listed, (
        f"ListFunctions after the refused delete holds {len(listed)} id(s), not the live one"
    )

    appsync.delete_function(apiId=api_id, functionId=function_id)
    gone = _refusal(lambda: appsync.get_function(apiId=api_id, functionId=function_id))
    assert gone == ("NotFoundException", f"function id {function_id} not found"), (
        f"GetFunction after deleting the well-formed id answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
