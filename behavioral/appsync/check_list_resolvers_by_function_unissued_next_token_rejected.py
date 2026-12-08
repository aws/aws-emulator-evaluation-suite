"""list-resolvers-by-function-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolvers-by-function-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["appsync"]

# Well-formed for the member's pattern, but never returned by any listing.
_FORGED_TOKEN = "bm90LWEtdG9rZW4tZnJvbS10aGlzLWxpc3Q"
_SDL = "type Query {\n  ping: String\n  pong: String\n}\n"
_STEP = (
    "export function request(ctx) { return { payload: 'pong' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_PIPE = (
    "export function request(ctx) { return {}; }\n"
    "export function response(ctx) { return ctx.prev.result; }\n"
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` draws; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the forged nextToken was accepted and listed {result!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResolversByFunction accepts the nextToken it issued for a one-item page and returns the
    other resolver, but refuses a token it never issued with BadRequestException.
    """
    api = ctx.client("appsync")
    api_id = api.create_graphql_api(
        name=ctx.unique_name("rbf-forged-token-"), authenticationType="API_KEY",
    )["graphqlApi"]["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: api.delete_graphql_api(apiId=a), "NotFoundException"))
    assert re.match(r"^[a-z0-9]{26}$", api_id), f"apiId {api_id!r} is not 26 lowercase alphanumerics"

    api.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() / 4))
    while (status := api.get_schema_creation_status(apiId=api_id)["status"]) != "SUCCESS":
        assert status != "FAILED" and time.monotonic() < deadline, f"schema build ended {status!r}"
        time.sleep(1)

    api.create_data_source(apiId=api_id, name="local_none", type="NONE")
    fn_id = api.create_function(
        apiId=api_id, name="pong_step", dataSourceName="local_none", code=_STEP, runtime=_RUNTIME
    )["functionConfiguration"]["functionId"]
    assert re.match(r"^[a-z0-9]{26}$", fn_id), f"functionId {fn_id!r} has an unexpected shape"
    for field in ("ping", "pong"):
        api.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, kind="PIPELINE",
            pipelineConfig={"functions": [fn_id]}, code=_PIPE, runtime=_RUNTIME,
        )

    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() / 4))
    while True:
        everything = api.list_resolvers_by_function(apiId=api_id, functionId=fn_id, maxResults=25)
        if len(everything["resolvers"]) >= 2:
            break
        assert time.monotonic() < deadline, "the function's two resolvers never both appeared"
        time.sleep(1)
    assert sorted(r["fieldName"] for r in everything["resolvers"]) == ["ping", "pong"], (
        f"the unpaged listing returned {everything['resolvers']!r}"
    )

    head = api.list_resolvers_by_function(apiId=api_id, functionId=fn_id, maxResults=1)
    issued = head.get("nextToken")
    assert len(head["resolvers"]) == 1, f"a one-item page held {len(head['resolvers'])} resolvers"
    assert isinstance(issued, str) and issued.strip() == issued and issued, (
        f"a one-item page of two resolvers carried nextToken {issued!r}"
    )
    first_field = head["resolvers"][0]["fieldName"]
    other = ({"ping", "pong"} - {first_field}).pop()

    def follow(token: str) -> list:
        page = api.list_resolvers_by_function(
            apiId=api_id, functionId=fn_id, maxResults=1, nextToken=token)
        return [r["fieldName"] for r in page["resolvers"]]

    assert follow(issued) == [other], f"the issued nextToken did not lead to {other!r}"

    got = _refusal(lambda: follow(_FORGED_TOKEN))
    assert got == ("BadRequestException", "Invalid pagination token given."), f"the forged token drew {got!r}"

    assert follow(issued) == [other], f"after the refusal the issued nextToken no longer led to {other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
