"""create-function-long-data-source-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-long-data-source-name-rejected"
GROUP = "function"
SERVICES = ["appsync"]

_NAME_MAX = 65536
_JS = (
    "export function request(ctx) { return {payload: ctx.args}; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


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
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _function_names(appsync, api_id: str) -> list[str]:
    names: list[str] = []
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        names.extend(f["name"] for f in page["functions"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a dataSourceName of 65536 or more characters as invalid, before any
    lookup, while a short name naming no data source is not found; neither creates a function."""
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnds-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    source = ctx.unique_name("sim2real_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )

    good = ctx.unique_name("sim2real_fn_ok_").replace("-", "_")
    created = appsync.create_function(
        apiId=api_id, name=good, dataSourceName=source, runtime=_RUNTIME, code=_JS
    )["functionConfiguration"]
    good_id = created["functionId"]
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_function(apiId=api_id, functionId=good_id),
            "NotFoundException",
        )
    )
    assert created["dataSourceName"] == source, (
        f"control function points at {created['dataSourceName']!r}, expected {source!r}"
    )

    invalid = (
        "BadRequestException",
        "The DataSource is invalid. Please refer to the documentation for more details.",
    )
    for length in (_NAME_MAX, _NAME_MAX + 1):
        attempt = ctx.unique_name("sim2real_fn_long_").replace("-", "_")
        got = _refusal(
            lambda n=attempt, size=length: appsync.create_function(
                apiId=api_id, name=n, dataSourceName="d" * size, runtime=_RUNTIME, code=_JS
            )
        )
        assert got == invalid, f"a {length}-character dataSourceName: expected {invalid!r}, got {got!r}"

    missing = ctx.unique_name("sim2real_absent_").replace("-", "_")
    got = _refusal(
        lambda: appsync.create_function(
            apiId=api_id,
            name=ctx.unique_name("sim2real_fn_miss_").replace("-", "_"),
            dataSourceName=missing,
            runtime=_RUNTIME,
            code=_JS,
        )
    )
    expected = ("NotFoundException", "Data source not found.")
    assert got == expected, (
        f"a short dataSourceName naming no data source: expected {expected!r}, got {got!r}"
    )

    names = _function_names(appsync, api_id)
    assert names == [good], f"the API should hold only the control function {good!r}, found {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
