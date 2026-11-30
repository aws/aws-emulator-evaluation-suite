"""js-resolver-util-math-rounds-half-up-and-bounds-pair."""
from __future__ import annotations

import json
import math
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-util-math-rounds-half-up-and-bounds-pair"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SCHEMA = """
type Query {
  numbers(high: Float!, low: Float!, near: Float!): String
}
"""

# util.math.roundNum is evaluated on the GraphQL arguments, so every value comes from the query.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args };
}

export function response(ctx) {
  const a = ctx.result;
  return JSON.stringify({
    highRounded: util.math.roundNum(a.high),
    lowRounded: util.math.roundNum(a.low),
    nearRounded: util.math.roundNum(a.near),
    smaller: util.math.minVal(a.high, a.low),
    larger: util.math.maxVal(a.high, a.low),
  });
}
"""

_QUERY = "query Q($h: Float!, $l: Float!, $n: Float!) { numbers(high: $h, low: $l, near: $n) }"


def _ignore_missing(undo):
    """A cleanup for ``undo``; AppSync's NotFoundException means it is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _await_schema(appsync, api_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {state['status']!r} after {budget_s}s")
        time.sleep(2)


def _ask(ctx, url, key, variables):
    """POST the query; a key that has not reached the edge yet answers 401, so retry that only."""
    for attempt in range(8):
        resp = requests.post(
            ctx.endpoint_url(url),
            json={"query": _QUERY, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if resp.status_code != 401:
            return resp
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"API key still refused after retries: {resp.status_code} {resp.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An APPSYNC_JS resolver's util.math rounds a half toward positive infinity (6.5 to 7, -3.5 to -3)
    and minVal/maxVal pick the pair's bounds, all visible in the GraphQL answer.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/math-helpers-in-util-math.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsmath-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real math caller")["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="math_source", type="NONE")
    ctx.on_cleanup(
        _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="math_source"))
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="numbers",
        dataSourceName="math_source",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE,
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="numbers")
        )
    )

    high, low, near = 6.5, -3.5, 6.49
    resp = _ask(ctx, api["uris"]["GRAPHQL"], key_id, {"h": high, "l": low, "n": near})
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text!r}"
    body = resp.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    got = json.loads(body["data"]["numbers"])

    assert got["highRounded"] == math.floor(high + 0.5) == 7, f"roundNum(6.5) gave {got!r}"
    assert got["lowRounded"] == math.floor(low + 0.5) == -3, f"roundNum(-3.5) gave {got!r}"
    assert got["nearRounded"] == 6, f"roundNum(6.49), just under the half, gave {got!r}"
    assert got["smaller"] == min(high, low), f"minVal(6.5, -3.5) gave {got!r}"
    assert got["larger"] == max(high, low), f"maxVal(6.5, -3.5) gave {got!r}"
    assert sorted(got) == ["highRounded", "larger", "lowRounded", "nearRounded", "smaller"], (
        f"the resolver answered keys {sorted(got)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
