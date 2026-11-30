"""js-pipeline-prev-result-threads-each-stage-output."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-pipeline-prev-result-threads-each-stage-output"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Relay {
  trail: [String]
  last: String
  size: Int
}
type Query {
  relay(seed: String!): Relay
}
schema { query: Query }
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

# The resolver's request handler result is what the first function reads as ctx.prev.result.
_RESOLVER_CODE = """
export function request(ctx) {
  return { trail: [ctx.args.seed], stage: 'resolver' };
}

export function response(ctx) {
  const done = ctx.prev.result;
  return { trail: done.trail, last: done.stage, size: done.trail.length };
}
"""

_FIRST_CODE = """
export function request(ctx) {
  const before = ctx.prev.result;
  const note = before.stage + ':' + before.trail[0].length;
  return { payload: { trail: before.trail.concat([note]), stage: 'first' } };
}

export function response(ctx) {
  return ctx.result;
}
"""

_SECOND_CODE = """
export function request(ctx) {
  const before = ctx.prev.result;
  const note = before.stage + ':' + before.trail[before.trail.length - 1].toUpperCase();
  return { payload: { trail: before.trail.concat([note]), stage: 'second' } };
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
    """In an APPSYNC_JS pipeline, ctx.prev.result hands each stage the previous stage's result:
    the request handler's to the first function, each function's to the next, the last's to the
    response handler.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-context-reference-js.html
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-jsprev-")

    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_data_source(apiId=api_id, name="passthrough")
    ))

    fn_ids = []
    for label, code in (("stageOne", _FIRST_CODE), ("stageTwo", _SECOND_CODE)):
        fn_id = appsync.create_function(
            apiId=api_id, name=label, dataSourceName="passthrough", runtime=_RUNTIME, code=code,
        )["functionConfiguration"]["functionId"]
        ctx.on_cleanup(_ignore_missing(
            lambda fid=fn_id: appsync.delete_function(apiId=api_id, functionId=fid)
        ))
        fn_ids.append(fn_id)

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="relay", kind="PIPELINE",
        pipelineConfig={"functions": fn_ids}, runtime=_RUNTIME, code=_RESOLVER_CODE,
    )
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="relay")
    ))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    query = "query Q($seed: String!) { relay(seed: $seed) { trail last size } }"
    for seed in ("amber", "obsidian7"):
        status, body = _ask_once_key_works(ctx, url, key_id, query, {"seed": seed})
        assert status == 200, f"GraphQL POST for seed {seed!r} answered {status}: {body!r}"
        assert "errors" not in body, f"the pipeline raised GraphQL errors: {body['errors']!r}"
        got = body["data"]["relay"]
        first_note = f"resolver:{len(seed)}"
        want = {
            "trail": [seed, first_note, f"first:{first_note.upper()}"],
            "last": "second",
            "size": 3,
        }
        assert got == want, (
            f"seed {seed!r}: each stage should extend the trail it read from ctx.prev.result; "
            f"got {got!r}, want {want!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
