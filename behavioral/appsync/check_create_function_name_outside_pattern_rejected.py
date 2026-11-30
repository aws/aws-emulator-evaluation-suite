"""create-function-name-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-name-outside-pattern-rejected"
GROUP = "functions"
SERVICES = ["appsync"]

_INVALID = "The Function name is invalid. Please refer to the documentation for more details."
_REQUEST = '{"version": "2018-05-29", "payload": {"echo": $util.toJson($ctx.args)}}'
_RESPONSE = "$util.toJson($ctx.result)"


def _gone_ok(undo):
    """Cleanup calling ``undo``; only NotFoundException means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _function_names(appsync, api_id: str) -> dict[str, str]:
    """Function name -> function id for every function of ``api_id``."""
    found: dict[str, str] = {}
    for page in appsync.get_paginator("list_functions").paginate(apiId=api_id):
        found.update({f["name"]: f["functionId"] for f in page["functions"]})
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction refuses a name that starts with a digit or holds a hyphen and stores nothing,
    while a name of letters, digits and underscores that starts with an underscore is created.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-fn-names-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name="passthrough")))

    def create(name: str) -> dict:
        return appsync.create_function(
            apiId=api_id,
            name=name,
            dataSourceName="passthrough",
            functionVersion="2018-05-29",
            requestMappingTemplate=_REQUEST,
            responseMappingTemplate=_RESPONSE,
        )["functionConfiguration"]

    for bad in ("2ndStep", "lookup-user"):
        try:
            made = create(bad)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
        else:
            ctx.on_cleanup(
                _gone_ok(
                    lambda fid=made["functionId"]: appsync.delete_function(
                        apiId=api_id, functionId=fid
                    )
                )
            )
            raise AssertionError(f"CreateFunction accepted the name {bad!r}: {made!r}")
        assert got == ("BadRequestException", _INVALID), (
            f"name {bad!r}: expected ('BadRequestException', {_INVALID!r}), got {got!r}"
        )

    good = create("_step2_lookup_user")
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_function(apiId=api_id, functionId=good["functionId"]))
    )
    read = appsync.get_function(apiId=api_id, functionId=good["functionId"])[
        "functionConfiguration"
    ]
    assert read["name"] == "_step2_lookup_user", (
        f"GetFunction returned name {read['name']!r}, expected '_step2_lookup_user'"
    )

    names = _function_names(appsync, api_id)
    assert set(names) == {"_step2_lookup_user"}, (
        f"ListFunctions returned {sorted(names)!r}; expected only the accepted function"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
