"""js-pipeline-stash-mutations-persist-within-one-request-only."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-pipeline-stash-mutations-persist-within-one-request-only"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Ledger {
  seenAtEntry: String
  keys: [String]
  origin: String
  counter: Int
  reversed: String
}
type Query {
  ledger(word: String!): Ledger
}
schema { query: Query }
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_RESOLVER_CODE = """
export function request(ctx) {
  ctx.stash.seenAtEntry = Object.keys(ctx.stash).sort().join(',');
  ctx.stash.origin = ctx.args.word;
  ctx.stash.scratch = 'temporary';
  return {};
}

export function response(ctx) {
  return {
    seenAtEntry: ctx.stash.seenAtEntry,
    keys: Object.keys(ctx.stash).sort(),
    origin: ctx.stash.origin,
    counter: ctx.stash.counter,
    reversed: ctx.stash.reversed,
  };
}
"""

# Adds a counter and removes a key in its request handler, then bumps the counter in its response.
_COUNT_CODE = """
export function request(ctx) {
  ctx.stash.counter = 1;
  delete ctx.stash.scratch;
  return { payload: {} };
}

export function response(ctx) {
  ctx.stash.counter = ctx.stash.counter + 1;
  return ctx.result;
}
"""

_REVERSE_CODE = """
export function request(ctx) {
  Object.assign(ctx.stash, { reversed: ctx.stash.origin.split('').reverse().join('') });
  return { payload: {} };
}

export function response(ctx) {
  return ctx.result;
}
"""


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
    """ctx.stash in an APPSYNC_JS pipeline carries keys added, updated and deleted by each handler
    to the response handler, and every GraphQL request starts with an empty stash.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-context-reference-js.html
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-jsstash-")

    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="blank", type="NONE")
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="blank")))

    fn_ids = []
    for label, code in (("countStep", _COUNT_CODE), ("reverseStep", _REVERSE_CODE)):
        fn_id = appsync.create_function(
            apiId=api_id, name=label, dataSourceName="blank", runtime=_RUNTIME, code=code,
        )["functionConfiguration"]["functionId"]
        ctx.on_cleanup(_ignore_missing(
            lambda fid=fn_id: appsync.delete_function(apiId=api_id, functionId=fid)
        ))
        fn_ids.append(fn_id)

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ledger", kind="PIPELINE",
        pipelineConfig={"functions": fn_ids}, runtime=_RUNTIME, code=_RESOLVER_CODE,
    )
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="ledger")
    ))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    query = "query Q($w: String!) { ledger(word: $w) { seenAtEntry keys origin counter reversed } }"
    # The second request repeats the pipeline: a stash leaking across requests shows a counter of 4
    # or the first word's keys at entry.
    for word in ("lantern", "Quokka42"):
        status, body = _ask_once_key_works(ctx, url, key_id, query, {"w": word})
        assert status == 200, f"GraphQL POST for {word!r} answered {status}: {body!r}"
        assert "errors" not in body, f"the pipeline raised GraphQL errors: {body['errors']!r}"
        got = body["data"]["ledger"]
        want = {
            "seenAtEntry": "",
            "keys": ["counter", "origin", "reversed", "seenAtEntry"],
            "origin": word,
            "counter": 2,
            "reversed": word[::-1],
        }
        assert got == want, f"stash after the pipeline for {word!r} was {got!r}, want {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
