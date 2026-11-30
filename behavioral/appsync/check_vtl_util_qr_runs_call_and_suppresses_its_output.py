"""vtl-util-qr-runs-call-and-suppresses-its-output."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-qr-runs-call-and-suppresses-its-output"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Bag {
  loud: String
  quiet: String
  alias: String
  items: [String]
}
type Query {
  bag(a: String!, b: String!, c: String!, d: String!): Bag
}
schema { query: Query }
"""

# The unwrapped add renders its boolean return into the template text; the wrapped ones run the
# same add and render nothing. The leading wrapped add keeps the template's first byte a brace.
_REQUEST = """#set($bag = [])
$util.qr($bag.add($ctx.args.a))
{
  "version": "2018-05-29",
  "payload": {
    "loud": "$bag.add($ctx.args.b)",
    "quiet": "$util.qr($bag.add($ctx.args.c))",
    "alias": "$util.quiet($bag.add($ctx.args.d))",
    "items": $util.toJson($bag)
  }
}"""

_RESPONSE = "$util.toJson($ctx.result)"


def _ignore_missing(undo):
    """A teardown that treats NotFoundException as already gone and raises anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url, key, query, variables):
    """POST one GraphQL request with the API key; returns (status, decoded body)."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        return exc.code, json.loads(raw) if raw.strip().startswith("{") else raw


def _ask_once_key_works(ctx, url, key, query, variables):
    """Retry only while a freshly minted API key is still being refused with 401."""
    delay = 1.0
    for _ in range(10):
        status, body = _ask(ctx, url, key, query, variables)
        if status != 401:
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the API key was still refused after 10 attempts: {body!r}")


def _schema_ready(appsync, api_id):
    deadline = time.monotonic() + 120
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        if got["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {got.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {got['status']!r} after 120 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.qr and $util.quiet in a VTL mapping template run the wrapped call but render nothing,
    while the same call unwrapped renders its return value into the GraphQL response.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-mapping-template-reference-programming-guide.html
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-vtlqr-")

    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="localonly", type="NONE")
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_data_source(apiId=api_id, name="localonly")
    ))

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="bag", dataSourceName="localonly",
        requestMappingTemplate=_REQUEST, responseMappingTemplate=_RESPONSE,
    )
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="bag")
    ))

    words = {"a": "kestrel", "b": "heron", "c": "plover", "d": "avocet"}
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    query = (
        "query Q($a: String!, $b: String!, $c: String!, $d: String!) {"
        " bag(a: $a, b: $b, c: $c, d: $d) { loud quiet alias items } }"
    )
    status, body = _ask_once_key_works(ctx, url, key_id, query, words)
    assert status == 200, f"GraphQL POST answered {status}: {body!r}"
    assert "errors" not in body, f"the mapping template raised GraphQL errors: {body['errors']!r}"
    got = body["data"]["bag"]

    assert got["loud"] == "true", (
        f"an unwrapped List.add should render its return value 'true'; got {got['loud']!r}"
    )
    assert got["quiet"] == "", f"$util.qr should render nothing; got {got['quiet']!r}"
    assert got["alias"] == "", f"$util.quiet should render nothing; got {got['alias']!r}"
    want_items = [words["a"], words["b"], words["c"], words["d"]]
    assert got["items"] == want_items, (
        f"every add should have run in template order, wrapped or not; list was {got['items']!r}, "
        f"want {want_items!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
