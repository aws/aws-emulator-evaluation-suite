"""js-early-return-skip-to-next-or-end-in-pipeline-function."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-early-return-skip-to-next-or-end-in-pipeline-function"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  viaNext(seed: String!): String
  viaEnd(seed: String!): String
  fromResolver(seed: String!): String
}

schema {
  query: Query
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

# Each stage appends its own mark to a trail carried through ctx.prev.result.
_STOP_NEXT = """import { runtime } from '@aws-appsync/utils';
export function request(ctx) {
  runtime.earlyReturn({ trail: [ctx.args.seed, 'stop-request'] });
  return { payload: { trail: ['unreachable'] } };
}
export function response(ctx) {
  return { trail: [...ctx.result.trail, 'stop-response'] };
}
"""

_STOP_END = """import { runtime } from '@aws-appsync/utils';
export function request(ctx) {
  runtime.earlyReturn({ trail: [ctx.args.seed, 'stop-request'] }, { skipTo: 'END' });
  return { payload: { trail: ['unreachable'] } };
}
export function response(ctx) {
  return { trail: [...ctx.result.trail, 'stop-response'] };
}
"""

_APPEND = """export function request(ctx) {
  const before = ctx.prev.result ? ctx.prev.result.trail : [ctx.args.seed];
  return { payload: { trail: [...before, 'append-request'] } };
}
export function response(ctx) {
  return { trail: [...ctx.result.trail, 'append-response'] };
}
"""

_PIPELINE = """export function request(ctx) {
  return {};
}
export function response(ctx) {
  return ctx.prev.result.trail.join('>');
}
"""

_PIPELINE_SHORT = """import { runtime } from '@aws-appsync/utils';
export function request(ctx) {
  runtime.earlyReturn(ctx.args.seed + '>resolver-request');
  return {};
}
export function response(ctx) {
  return 'resolver-response';
}
"""


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _await_schema(appsync, api_id: str, budget_s: float = 120.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"schema was refused: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {state['status']!r} after {budget_s}s")
        time.sleep(2.0)


def _ask(ctx, url: str, key: str, field: str, seed: str, budget_s: float = 90.0) -> dict:
    """The first response whose field carries a value, while new resolvers start serving."""
    query = f"query Q($seed: String!) {{ {field}(seed: $seed) }}"
    deadline = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": query, "variables": {"seed": seed}},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        assert resp.status_code == 200, f"{field}: POST answered {resp.status_code}: {resp.text[:300]!r}"
        body = resp.json()
        if (body.get("data") or {}).get(field) is not None:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{field} never answered: {body!r}")
        time.sleep(2.0)


def _function(appsync, api_id: str, name: str, code: str) -> str:
    created = appsync.create_function(
        apiId=api_id, name=name, dataSourceName="passthrough", runtime=_RUNTIME, code=code
    )
    return created["functionConfiguration"]["functionId"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """runtime.earlyReturn in a function skips its data source and response handler, then runs the
    next function by default or jumps to the resolver response with skipTo END; in the resolver
    request handler its value becomes the field's result, with no function or response handler run.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/runtime-utils-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-early-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _await_schema(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")

    stop_next = _function(appsync, api_id, "stopNext", _STOP_NEXT)
    stop_end = _function(appsync, api_id, "stopEnd", _STOP_END)
    append = _function(appsync, api_id, "append", _APPEND)

    for field, chain, code in (
        ("viaNext", [stop_next, append], _PIPELINE),
        ("viaEnd", [stop_end, append], _PIPELINE),
        ("fromResolver", [append], _PIPELINE_SHORT),
    ):
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            kind="PIPELINE",
            pipelineConfig={"functions": chain},
            runtime=_RUNTIME,
            code=code,
        )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    seed = ctx.unique_name("s")
    expected = {
        "viaNext": f"{seed}>stop-request>append-request>append-response",
        "viaEnd": f"{seed}>stop-request",
        "fromResolver": f"{seed}>resolver-request",
    }
    for field, trail in expected.items():
        body = _ask(ctx, url, key, field, seed)
        assert "errors" not in body, f"{field}: the query returned errors {body['errors']!r}"
        got = body["data"][field]
        assert got == trail, f"{field}: expected trail {trail!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
