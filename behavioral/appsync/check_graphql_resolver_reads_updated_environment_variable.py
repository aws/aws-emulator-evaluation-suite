"""graphql-resolver-reads-updated-environment-variable."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-resolver-reads-updated-environment-variable"
GROUP = "environment"
SERVICES = ["appsync"]

_SDL = "type Query {\n  motto: String\n  unsetMotto: String\n}\nschema { query: Query }\n"
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_READ_MOTTO = (
    "export function request(ctx) { return {}; }\n"
    "export function response(ctx) { return ctx.env.MOTTO_TEXT; }\n"
)
_READ_UNSET = (
    "export function request(ctx) { return {}; }\n"
    "export function response(ctx) {\n"
    "  return ctx.env.NEVER_DEFINED === undefined ? 'undefined' : 'defined';\n"
    "}\n"
)
_QUERY = "query { motto unsetMotto }"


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


def _wait_schema(appsync, api_id: str) -> None:
    """Poll the schema build to its terminal status; a failed build fails the check."""
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            return
        if status["status"] == "FAILED":
            raise AssertionError(f"schema build failed: {status.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema build still {status['status']!r} after 120 s")
        time.sleep(2)


def _graphql_url(uris: dict) -> str:
    """The GraphQL address the API published; requests reach it through ``ctx.endpoint_route``."""
    if "GRAPHQL" not in uris:
        raise AssertionError(f"the API published no GRAPHQL address: {sorted(uris)!r}")
    return uris["GRAPHQL"]


def _post(ctx, url: str, key: str) -> tuple[int, dict]:
    target, extra = ctx.endpoint_route(url)
    resp = requests.post(
        target,
        json={"query": _QUERY},
        headers={"x-api-key": key, **extra},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _poll_motto(ctx, url: str, key: str, want: str) -> dict:
    """Query until ``motto`` reads ``want``: the endpoint may serve a new value a little later."""
    deadline = time.monotonic() + 90
    while True:
        status, body = _post(ctx, url, key)
        data = body.get("data") or {}
        if status == 200 and data.get("motto") == want:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"motto never read {want!r}; last answer {status} {body!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A resolver reads the API's environment variables through ctx.env at query time: the
    live endpoint serves the stored value, follows a replacement, and leaves an unset name undefined."""
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envq-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables={"MOTTO_TEXT": "steady as she goes"}
    )

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _wait_schema(appsync, api_id)

    source = ctx.unique_name("sim2real_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"
        )
    )
    for field, code in (("motto", _READ_MOTTO), ("unsetMotto", _READ_UNSET)):
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName=source,
            runtime=_RUNTIME,
            code=code,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
                "NotFoundException",
            )
        )

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real env query")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException")
    )
    url = _graphql_url(api["uris"])

    first = _poll_motto(ctx, url, key_id, "steady as she goes")
    assert first["data"]["unsetMotto"] == "undefined", (
        f"an environment variable never defined read as {first['data']['unsetMotto']!r}"
    )
    assert "errors" not in first, f"the query reported errors: {first.get('errors')!r}"

    appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables={"MOTTO_TEXT": "full speed ahead"}
    )
    second = _poll_motto(ctx, url, key_id, "full speed ahead")
    assert second["data"]["unsetMotto"] == "undefined", (
        f"after the replacement an undefined variable read as {second['data']['unsetMotto']!r}"
    )

    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == {"MOTTO_TEXT": "full speed ahead"}, (
        f"the stored variables are {stored!r}, expected only the replacement"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
