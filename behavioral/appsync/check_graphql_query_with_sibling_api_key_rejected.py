"""graphql-query-with-sibling-api-key-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-query-with-sibling-api-key-rejected"
GROUP = "authorization"
SERVICES = ["appsync"]

_SDL = "type Query {\n  ping(word: String!): String\n}\n\nschema {\n  query: Query\n}\n"

# A NONE data source makes no backend call, so the request handler returns the reply early.
_RESOLVER_JS = (
    "import { runtime } from '@aws-appsync/utils';\n"
    "export function request(ctx) {\n"
    "  runtime.earlyReturn(`pong:${ctx.args.word}`);\n"
    "  return {};\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)

_QUERY = "query Ping($w: String!) { ping(word: $w) }"
_DENIAL = {
    "errors": [
        {"errorType": "UnauthorizedException", "message": "You are not authorized to make this call."}
    ]
}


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


def _build_api(ctx, appsync, label: str) -> tuple[str, str]:
    """An API_KEY API serving ``ping`` from a NONE resolver; returns its GraphQL URL and key."""
    api = appsync.create_graphql_api(
        name=ctx.unique_name(f"sim2real-sibkey-{label}-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    state = "PROCESSING"
    for _ in range(25):
        state = appsync.get_schema_creation_status(apiId=api_id)["status"]
        if state in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        time.sleep(2)
    assert state in ("SUCCESS", "ACTIVE"), f"schema for API {label} ended in {state!r}"
    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="ping",
        kind="UNIT",
        dataSourceName="local",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_RESOLVER_JS,
    )
    key = appsync.create_api_key(apiId=api_id, description=f"sim2real key {label}")["apiKey"]["id"]
    return ctx.endpoint_url(api["uris"]["GRAPHQL"]), key


def _post(ctx, url: str, key: str, word: str) -> requests.Response:
    return requests.post(
        url,
        json={"query": _QUERY, "variables": {"w": word}},
        headers={"x-api-key": key},
        timeout=20,
        verify=ctx.http_verify,
    )


def _answered(ctx, url: str, key: str, word: str) -> dict:
    """Poll until the key's own API resolves ``ping``; a new key and resolver take a moment."""
    last = None
    for _ in range(25):
        resp = _post(ctx, url, key, word)
        last = (resp.status_code, resp.text[:300])
        if resp.status_code == 200 and (resp.json().get("data") or {}).get("ping"):
            return resp.json()
        time.sleep(2)
    raise AssertionError(f"the API never answered its own key; last answer {last!r}")


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """An API key authorizes only the GraphQL API that issued it: a live key of a sibling API
    in the same account gets 401 UnauthorizedException and no data, while each key answers at home.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    home_url, home_key = _build_api(ctx, appsync, "home")
    sibling_url, sibling_key = _build_api(ctx, appsync, "sibling")
    assert home_key != sibling_key, "the two APIs were issued the same key"

    home = _answered(ctx, home_url, home_key, "home")
    assert home == {"data": {"ping": "pong:home"}}, f"home key on home API answered {home!r}"
    sibling = _answered(ctx, sibling_url, sibling_key, "sibling")
    assert sibling == {"data": {"ping": "pong:sibling"}}, (
        f"sibling key on its own API answered {sibling!r}"
    )

    refused = _post(ctx, home_url, sibling_key, "intruder")
    assert refused.status_code == 401, (
        f"sibling key on home API got HTTP {refused.status_code}: {refused.text[:300]!r}"
    )
    ctype = refused.headers.get("Content-Type", "")
    assert ctype.split(";")[0].strip().lower() == "application/json", (
        f"refusal Content-Type was {ctype!r}"
    )
    assert refused.headers.get("x-amzn-ErrorType") == "UnauthorizedException", (
        f"refusal x-amzn-ErrorType header was {refused.headers.get('x-amzn-ErrorType')!r}"
    )
    body = refused.json()
    assert body == _DENIAL, f"refusal body was {body!r}, expected {_DENIAL!r}"
    assert "pong" not in refused.text, f"the refused request reached the resolver: {refused.text!r}"

    again = _post(ctx, home_url, home_key, "after")
    assert again.status_code == 200 and again.json() == {"data": {"ping": "pong:after"}}, (
        f"home key after the refusal got HTTP {again.status_code}: {again.text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
