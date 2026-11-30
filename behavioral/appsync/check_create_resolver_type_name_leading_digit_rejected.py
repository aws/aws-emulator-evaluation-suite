"""create-resolver-type-name-leading-digit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resolver-type-name-leading-digit-rejected"
GROUP = "resolver"
SERVICES = ["appsync"]

_SCHEMA = b"type Query {\n  greeting: String\n}\n"
_HANDLER = (
    "export function request(ctx) { return { payload: 'hello' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


def _ignore_missing(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _await_schema(appsync, api_id: str, limit_s: float = 120.0) -> None:
    """Wait for the schema build to finish; a failed build or an exhausted limit fails."""
    stop = time.monotonic() + limit_s
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert status["status"] != "FAILED", f"schema build failed: {status.get('details')!r}"
        assert time.monotonic() < stop, f"schema build still {status['status']!r} at {limit_s}s"
        time.sleep(2)


def _error_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` fails with; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _resolver_fields(appsync, api_id: str, type_name: str) -> set[str]:
    fields: set[str] = set()
    kwargs: dict = {"apiId": api_id, "typeName": type_name}
    while True:
        page = appsync.list_resolvers(**kwargs)
        fields.update(r["fieldName"] for r in page["resolvers"])
        if not page.get("nextToken"):
            return fields
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResolver refuses a typeName starting with a digit as a type the schema lacks and
    attaches nothing; the same request on the valid type name Query is then accepted.
    """
    appsync = ctx.client("appsync")

    api_id = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-tname-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA)
    _await_schema(appsync, api_id)

    ds = "noop_source"
    appsync.create_data_source(apiId=api_id, name=ds, type="NONE")
    ctx.on_cleanup(
        lambda: _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name=ds))
    )

    def attach(type_name: str):
        return appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName="greeting", dataSourceName=ds,
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_HANDLER,
        )

    error = _error_of(lambda: attach("1Query"))
    assert error == ("NotFoundException", "Type not found."), (
        f"typeName '1Query' was refused with {error!r}"
    )
    attached = _resolver_fields(appsync, api_id, "Query")
    assert attached == set(), f"after the refusal Query already has resolvers on {attached!r}"

    created = attach("Query")["resolver"]
    ctx.on_cleanup(lambda: _ignore_missing(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="greeting")
    ))
    assert (created["typeName"], created["fieldName"]) == ("Query", "greeting"), (
        f"CreateResolver on Query returned {created.get('typeName')!r}.{created.get('fieldName')!r}"
    )
    attached = _resolver_fields(appsync, api_id, "Query")
    assert attached == {"greeting"}, f"ListResolvers on Query lists fields {attached!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
