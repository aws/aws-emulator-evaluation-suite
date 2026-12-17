"""js-pipeline-function-util-unauthorized-halts-later-functions-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-pipeline-function-util-unauthorized-halts-later-functions-rejected"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SDL = """
type Query {
  vault(owner: String!): String
}
"""

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

GATE_CODE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  if (ctx.args.owner !== 'keeper') {
    util.unauthorized();
  }
  return { payload: `opened by ${ctx.args.owner}` };
}
export function response(ctx) {
  return ctx.result;
}
"""

# The second function marks every request it sees with an appended entry.
SEAL_CODE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  util.appendError(`seal applied for ${ctx.args.owner}`, 'SealApplied');
  return { payload: `${ctx.prev.result} and sealed` };
}
export function response(ctx) {
  return ctx.result;
}
"""

RESOLVER_CODE = """
export function request(ctx) {
  return {};
}
export function response(ctx) {
  return ctx.prev.result;
}
"""

QUERY = 'query { allowed: vault(owner: "keeper") denied: vault(owner: "intruder") }'


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _graphql(ctx, url, key, query):
    """POST one GraphQL query with the API key; returns (status, body)."""
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target,
        data=json.dumps({"query": query}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


def _schema_ready(appsync, api_id):
    """Polls the schema build to its terminal state and requires SUCCESS."""
    deadline = time.monotonic() + 120
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] in ("SUCCESS", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"schema build did not finish in 120 s: {st!r}")
        time.sleep(2)
    assert st["status"] == "SUCCESS", f"schema build ended {st['status']!r}: {st.get('details')!r}"


def _first_answer(ctx, url, key):
    """Sends the query until the new API key is accepted; returns the first 200 answer."""
    last = None
    for attempt in range(10):
        last = _graphql(ctx, url, key, QUERY)
        if last[0] == 200 and isinstance(last[1].get("data"), dict):
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the GraphQL endpoint never answered the query: {last!r}")


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """util.unauthorized in a pipeline function's request handler denies its field with one
    Unauthorized entry and runs no later function, while an allowed alias runs the whole pipeline.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-pipe-unauth-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="Local", type="NONE")
    fn_ids = []
    for name, code in (("Gate", GATE_CODE), ("Seal", SEAL_CODE)):
        fn = appsync.create_function(
            apiId=api_id, name=name, dataSourceName="Local", runtime=RUNTIME, code=code
        )["functionConfiguration"]
        fn_ids.append(fn["functionId"])
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="vault",
        kind="PIPELINE",
        pipelineConfig={"functions": fn_ids},
        runtime=RUNTIME,
        code=RESOLVER_CODE,
    )

    key = appsync.create_api_key(apiId=api_id, description="sim2real pipeline gate")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id, k=key: appsync.delete_api_key(apiId=a, id=k), "NotFoundException")
    )

    status, body = _first_answer(ctx, url, key)
    assert status == 200, f"a field denial must not fail the request: HTTP {status!r} {body!r}"
    data = body["data"]
    assert data.get("allowed") == "opened by keeper and sealed", (
        f"the allowed alias must run both functions, got {data.get('allowed')!r}"
    )
    assert "denied" in data and data["denied"] is None, (
        f"the denied alias must be present and null, got data={data!r}"
    )

    errors = body.get("errors")
    assert isinstance(errors, list), f"the denial must be reported in errors: {body!r}"
    by_alias = {}
    for e in errors:
        by_alias.setdefault(tuple(e.get("path") or []), []).append(
            (e.get("errorType"), e.get("message"))
        )
    assert by_alias.get(("allowed",)) == [("SealApplied", "seal applied for keeper")], (
        f"the allowed alias must carry only the second function's entry: {by_alias!r}"
    )
    assert by_alias.get(("denied",)) == [
        ("Unauthorized", "Not Authorized to access vault on type Query")
    ], f"the denied alias must carry one Unauthorized entry and no later entry: {by_alias!r}"
    assert set(by_alias) == {("allowed",), ("denied",)}, f"unexpected error paths: {by_alias!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
