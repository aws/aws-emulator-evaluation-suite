"""single-character-root-type-resolver-serves-query."""
from __future__ import annotations

import json
import random
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "single-character-root-type-resolver-serves-query"
GROUP = "resolver"
SERVICES = ["appsync"]

# A one-character type name is the shortest typeName CreateResolver takes, here as the query root.
_SDL = "schema {\n  query: Q\n}\n\ntype Q {\n  m(a: Int!, b: Int!): Int\n}\n"
_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
_CODE = (
    "export function request(ctx) { return { payload: ctx.args.a * ctx.args.b + 7 }; }\n"
    "export function response(ctx) { return ctx.result; }\n"
)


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


def _ssl_context(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url: str, key: str, payload: dict) -> tuple[int, dict]:
    """One GraphQL POST authorised by an API key; an HTTP error is a status, not an exception."""
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target, method="POST", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A resolver attached to a one-character root query type is stored under that type and
    computes the query's answer from its arguments when the GraphQL endpoint is called.
    """
    appsync = ctx.client("appsync")
    rng = random.Random()

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-short-type-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert time.monotonic() < deadline, f"schema did not become active in 120 s: {state!r}"
        time.sleep(2)

    root = appsync.get_type(apiId=api_id, typeName="Q", format="SDL")["type"]
    assert root["name"] == "Q", f"GetType for the root type returned {root!r}"

    source = ctx.unique_name("sim2real_local_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))

    appsync.create_resolver(apiId=api_id, typeName="Q", fieldName="m", dataSourceName=source,
                            runtime=_RUNTIME, code=_CODE)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Q", fieldName="m"),
        "NotFoundException"))

    stored = appsync.get_resolver(apiId=api_id, typeName="Q", fieldName="m")["resolver"]
    assert (stored["typeName"], stored["fieldName"], stored["dataSourceName"]) == ("Q", "m", source), (
        f"GetResolver returned type/field/source {stored.get('typeName')!r}/"
        f"{stored.get('fieldName')!r}/{stored.get('dataSourceName')!r}"
    )

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id),
                             "NotFoundException"))

    a, b = rng.randint(2, 999), rng.randint(2, 999)
    payload = {"query": "query P($a: Int!, $b: Int!) { m(a: $a, b: $b) }",
               "variables": {"a": a, "b": b}}
    pause = 1.0
    for attempt in range(8):
        # A just-created key can be refused briefly before the endpoint honours it.
        status, body = _post(ctx, api["uris"]["GRAPHQL"], key_id, payload)
        if status != 401 or attempt == 7:
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert status == 200, f"the query answered HTTP {status}: {body!r}"
    assert body == {"data": {"m": a * b + 7}}, f"for a={a}, b={b} the endpoint served {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
