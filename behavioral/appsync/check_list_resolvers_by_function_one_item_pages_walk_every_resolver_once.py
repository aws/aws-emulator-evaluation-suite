"""list-resolvers-by-function-one-item-pages-walk-every-resolver-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resolvers-by-function-one-item-pages-walk-every-resolver-once"
GROUP = "pagination"
SERVICES = ["appsync"]

_SDL = "type Query {\n  alpha: String\n  beta: String\n}\n"
_FN_CODE = (
    "export function request(ctx) { return { payload: 'v' }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)
_RESOLVER_CODE = (
    "export function request(ctx) { return {}; }\n"
    "export function response(ctx) { return ctx.prev.result; }\n"
)
_JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_ID = re.compile(r"^[a-z0-9]{26}$")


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


def _schema_ready(api, api_id: str, budget_s: float) -> None:
    """Poll the schema build until it reports SUCCESS; any other terminal status fails."""
    deadline = time.monotonic() + budget_s
    while True:
        st = api.get_schema_creation_status(apiId=api_id)
        if st["status"] == "SUCCESS":
            return
        assert st["status"] != "FAILED", f"schema build failed: {st.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {st['status']!r} after {budget_s}s"
        time.sleep(1)


def _listed_fields(api, api_id: str, fn_id: str, want: set, budget_s: float) -> None:
    """Poll an unpaged listing until every resolver the check attached is visible."""
    deadline = time.monotonic() + budget_s
    while True:
        got = api.list_resolvers_by_function(apiId=api_id, functionId=fn_id, maxResults=25)
        seen = {r["fieldName"] for r in got["resolvers"]}
        if want <= seen:
            return
        assert time.monotonic() < deadline, f"listing showed {sorted(seen)!r}, want {sorted(want)!r}"
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With maxResults=1 the first page of a function's resolvers holds one and a nextToken;
    passing it back yields the other, no resolver twice, and the last page carries no token.
    """
    api = ctx.client("appsync")
    gql = api.create_graphql_api(
        name=ctx.unique_name("sim2real-rbf-pages-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = gql["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: api.delete_graphql_api(apiId=a), "NotFoundException"))
    assert _ID.match(api_id), f"apiId {api_id!r} is not 26 lowercase alphanumerics"

    api.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(api, api_id, max(30.0, min(120.0, ctx.time_left() / 4)))

    api.create_data_source(apiId=api_id, name="none_source", type="NONE")
    fn = api.create_function(
        apiId=api_id, name="echo_step", dataSourceName="none_source", code=_FN_CODE, runtime=_JS
    )["functionConfiguration"]
    fn_id = fn["functionId"]
    assert _ID.match(fn_id), f"functionId {fn_id!r} is not 26 lowercase alphanumerics"

    for field in ("alpha", "beta"):
        api.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, kind="PIPELINE",
            pipelineConfig={"functions": [fn_id]}, code=_RESOLVER_CODE, runtime=_JS,
        )
    _listed_fields(api, api_id, fn_id, {"alpha", "beta"}, max(15.0, min(60.0, ctx.time_left() / 4)))

    first = api.list_resolvers_by_function(apiId=api_id, functionId=fn_id, maxResults=1)
    page1 = [r["fieldName"] for r in first["resolvers"]]
    assert len(page1) == 1, f"maxResults=1 returned {len(page1)} resolvers: {page1!r}"
    token = first.get("nextToken")
    assert isinstance(token, str) and re.match(r"^\S+$", token), (
        f"a full first page of two resolvers carried nextToken {token!r}"
    )

    second = api.list_resolvers_by_function(
        apiId=api_id, functionId=fn_id, maxResults=1, nextToken=token
    )
    page2 = [r["fieldName"] for r in second["resolvers"]]
    assert len(page2) == 1, f"the continuation page held {len(page2)} resolvers: {page2!r}"
    assert "nextToken" not in second, (
        f"the last page still carried a nextToken: {second.get('nextToken')!r}"
    )

    walked = page1 + page2
    assert sorted(walked) == ["alpha", "beta"], (
        f"the two pages together listed {walked!r}, want alpha and beta once each"
    )
    for r in first["resolvers"] + second["resolvers"]:
        assert r["typeName"] == "Query" and r["kind"] == "PIPELINE", (
            f"listed resolver is {r['typeName']!r}/{r['kind']!r}, want Query/PIPELINE"
        )
        assert r["pipelineConfig"]["functions"] == [fn_id], (
            f"resolver {r['fieldName']!r} lists functions {r['pipelineConfig']['functions']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
