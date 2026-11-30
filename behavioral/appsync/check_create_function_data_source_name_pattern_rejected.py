"""create-function-data-source-name-pattern-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-data-source-name-pattern-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_CODE = (
    "export function request(ctx) { return { payload: ctx.args }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(call, *gone: str):
    def undo() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return undo


def _function_names(appsync, api_id: str) -> set[str]:
    pages = appsync.get_paginator("list_functions").paginate(apiId=api_id)
    return {fn["name"] for page in pages for fn in page["functions"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a dataSourceName holding a hyphen, outside ^[_A-Za-z][_0-9A-Za-z]*$,
    as a data source not found and creates nothing; bound to the underscore name it is created.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fnds-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    source = ctx.unique_name("sim2real_fnds_src_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _drop(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )

    hyphenated = source.replace("_", "-")
    refused_name = ctx.unique_name("sim2real_fnds_refused_")
    code, message = _refusal(
        lambda: appsync.create_function(
            apiId=api_id, name=refused_name, dataSourceName=hyphenated, runtime=_JS, code=_CODE
        )
    )
    # The name is looked up rather than pattern-checked, so it is refused as an unknown source.
    assert code == "NotFoundException", f"a hyphenated dataSourceName drew {code!r}: {message!r}"
    assert message == "Data source not found.", (
        f"a hyphenated dataSourceName drew the message {message!r}"
    )

    bound_name = ctx.unique_name("sim2real_fnds_bound_")
    bound = appsync.create_function(
        apiId=api_id, name=bound_name, dataSourceName=source, runtime=_JS, code=_CODE
    )["functionConfiguration"]
    ctx.on_cleanup(
        _drop(
            lambda fid=bound["functionId"]: appsync.delete_function(apiId=api_id, functionId=fid),
            "NotFoundException",
        )
    )

    read = appsync.get_function(apiId=api_id, functionId=bound["functionId"])["functionConfiguration"]
    assert read["dataSourceName"] == source, (
        f"the created function is bound to data source {read.get('dataSourceName')!r}"
    )
    # A listing may trail the create; poll until it settles on the expected set.
    for attempt in range(8):
        names = _function_names(appsync, api_id)
        if names == {bound_name}:
            break
        time.sleep(2**attempt / 4)
    assert names == {bound_name}, f"the API lists functions {sorted(names)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
