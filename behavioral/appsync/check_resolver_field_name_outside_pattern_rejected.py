"""resolver-field-name-outside-pattern-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-field-name-outside-pattern-rejected"
GROUP = "resolver"
SERVICES = ["appsync"]

_SDL = "type Query {\n  echo_v2(word: String!): String\n}\n"
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_CODE = (
    "export function request(ctx) { return { payload: ctx.args.word }; }\n"
    "export function response(ctx) { return `${ctx.result}:${ctx.result.length}`; }\n"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url: str, key: str, query: str, variables: dict) -> tuple[int, dict]:
    """POST one GraphQL request with an API key; an HTTP error status is returned, not raised."""
    routed, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        routed, method="POST",
        data=json.dumps({"query": query, "variables": variables}).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _resolver_fields(appsync, api_id: str) -> set[str]:
    fields: set[str] = set()
    token = None
    while True:
        page = appsync.list_resolvers(apiId=api_id, typeName="Query",
                                      **({"nextToken": token} if token else {}))
        fields.update(r["fieldName"] for r in page["resolvers"])
        token = page.get("nextToken")
        if not token:
            return fields


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A resolver whose fieldName breaks the GraphQL name pattern (a hyphen) is refused and attaches
    nothing, while the underscore neighbour is created and serves the query it resolves.
    """
    appsync = ctx.client("appsync")

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-field-pattern-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert time.monotonic() < deadline, f"schema did not become active in 120 s: {status!r}"
        time.sleep(2)

    ds_name = ctx.unique_name("sim2real_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=ds_name, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=ds_name),
                             "NotFoundException"))

    def resolver(field: str):
        return appsync.create_resolver(apiId=api_id, typeName="Query", fieldName=field,
                                       dataSourceName=ds_name, runtime=_RUNTIME, code=_CODE)

    # Were it accepted, the resolver would be removed with the API that owns it.
    code, message = _refusal(lambda: resolver("echo-v2"))
    assert (code, message) == (
        "BadRequestException",
        "The field name name is invalid. Please refer to the documentation for more details.",
    ), (
        f"a hyphenated fieldName was answered {code!r}: {message!r}"
    )
    assert _resolver_fields(appsync, api_id) == set(), (
        f"the refused resolver left Query resolvers {sorted(_resolver_fields(appsync, api_id))!r}"
    )

    created = resolver("echo_v2")["resolver"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="echo_v2"),
        "NotFoundException"))
    assert created["fieldName"] == "echo_v2", f"created resolver is {created!r}"
    assert _resolver_fields(appsync, api_id) == {"echo_v2"}, (
        f"Query resolvers are {sorted(_resolver_fields(appsync, api_id))!r}, expected only echo_v2"
    )

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id),
                             "NotFoundException"))

    word = uuid.uuid4().hex[:10]
    query = "query Q($w: String!) { echo_v2(word: $w) }"
    delay = 1.0
    for attempt in range(8):
        # A new key can take a moment before the GraphQL endpoint accepts it.
        status_code, body = _graphql(ctx, api["uris"]["GRAPHQL"], key_id, query, {"w": word})
        if status_code != 401 or attempt == 7:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    assert status_code == 200, f"the query answered HTTP {status_code}: {body!r}"
    assert body == {"data": {"echo_v2": f"{word}:{len(word)}"}}, (
        f"the resolver served {body!r}, expected {word!r} with its length"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
