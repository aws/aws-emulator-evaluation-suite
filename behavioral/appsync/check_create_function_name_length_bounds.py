"""create-function-name-length-bounds."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-name-length-bounds"
GROUP = "functions"
SERVICES = ["appsync"]

# The model bounds a function name to 1..65536 characters of the GraphQL name grammar.
_LONGEST = 65536
_VTL = {
    "functionVersion": "2018-05-29",
    "requestMappingTemplate": '{"version": "2018-05-29", "payload": {}}',
    "responseMappingTemplate": "$util.toJson($ctx.result)",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        made = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    name = made.get("functionConfiguration", {}).get("name", "")
    raise AssertionError(f"a function was created with a {len(name)}-character name")


def _function_names(appsync, api_id: str) -> list[str]:
    names: list[str] = []
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        names.extend(f["name"] for f in page["functions"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses an empty name and names of 65536 and 65537 characters, storing no
    function for any of them, while a one-character name on the same data source is created.
    """
    appsync = ctx.client("appsync")
    # The SDK refuses an empty name itself; the service's own answer is what is asserted.
    raw = ctx.client("appsync", config=Config(parameter_validation=False))

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-behav-fnlen-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    assert len(api_id) == 26 and api_id.isalnum(), f"apiId has an unexpected form: {api_id!r}"

    source = "local_source"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )

    for length in (_LONGEST, _LONGEST + 1):
        got = _refused(
            lambda n="f" * length: appsync.create_function(
                apiId=api_id, name=n, dataSourceName=source, **_VTL
            )
        )
        expected = (
            "BadRequestException",
            "The Function name is invalid. Please refer to the documentation for more details.",
        )
        assert got == expected, f"a {length}-character name: expected {expected!r}, got {got!r}"

    got = _refused(
        lambda: raw.create_function(apiId=api_id, name="", dataSourceName=source, **_VTL)
    )
    expected = ("BadRequestException", "Function Name not specified.")
    assert got == expected, f"an empty name: expected {expected!r}, got {got!r}"

    names = _function_names(appsync, api_id)
    assert names == [], f"refused names left functions behind: {[len(n) for n in names]!r}"

    made = appsync.create_function(apiId=api_id, name="f", dataSourceName=source, **_VTL)[
        "functionConfiguration"
    ]
    function_id = made["functionId"]
    ctx.on_cleanup(
        _teardown(
            lambda fid=function_id: appsync.delete_function(apiId=api_id, functionId=fid),
            "NotFoundException",
        )
    )
    assert len(function_id) == 26 and function_id.isalnum(), (
        f"functionId has an unexpected form: {function_id!r}"
    )
    assert made["name"] == "f", f"the function was stored as {made['name']!r}, not 'f'"

    read = appsync.get_function(apiId=api_id, functionId=function_id)["functionConfiguration"]
    assert (read["name"], read["dataSourceName"]) == ("f", source), (
        f"GetFunction returned name {read['name']!r} on source {read['dataSourceName']!r}"
    )
    names = _function_names(appsync, api_id)
    assert names == ["f"], f"ListFunctions returned {[n[:20] for n in names]!r}, expected ['f']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
