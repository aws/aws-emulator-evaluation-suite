"""js-util-dynamodb-set-helpers-differ-from-generic-list-conversion."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-dynamodb-set-helpers-differ-from-generic-list-conversion"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  convert(words: [String!]!, count: Int!, flag: Boolean!): AWSJSON
}

schema {
  query: Query
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  const a = ctx.args;
  return {
    payload: {
      generic: util.dynamodb.toDynamoDB(a.words),
      stringSet: util.dynamodb.toStringSet(a.words),
      numberSet: util.dynamodb.toNumberSet([a.count, a.count + 1]),
      nothing: util.dynamodb.toNull(),
      values: util.dynamodb.toMapValues({ label: a.words[0], count: a.count, flag: a.flag }),
    },
  };
}
export function response(ctx) {
  return ctx.result;
}
"""

_QUERY = (
    "query C($words: [String!]!, $count: Int!, $flag: Boolean!) "
    "{ convert(words: $words, count: $count, flag: $flag) }"
)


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


def _convert(ctx, url: str, key: str, variables: dict, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": _QUERY, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        assert resp.status_code == 200, f"POST answered {resp.status_code}: {resp.text[:300]!r}"
        body = resp.json()
        if (body.get("data") or {}).get("convert") is not None:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"convert never answered: {body!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.dynamodb.toDynamoDB turns a list into an L of S values while toStringSet makes an SS;
    toNumberSet, toNull and toMapValues give NS, NULL and typed map values.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/dynamodb-helpers-in-util-dynamodb-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-ddbutil-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _await_schema(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="passthrough", type="NONE")
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="convert",
        dataSourceName="passthrough",
        runtime=_RUNTIME,
        code=_CODE,
    )

    words = ["north", ctx.unique_name("w")]
    count = 41
    body = _convert(
        ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key,
        {"words": words, "count": count, "flag": True},
    )
    assert "errors" not in body, f"the query returned errors {body['errors']!r}"
    got = json.loads(body["data"]["convert"])

    assert got["generic"] == {"L": [{"S": w} for w in words]}, (
        f"toDynamoDB of a string list should be an L of S values, got {got['generic']!r}"
    )
    assert got["stringSet"] == {"SS": words}, f"toStringSet gave {got['stringSet']!r}"
    assert got["numberSet"] == {"NS": [count, count + 1]}, f"toNumberSet gave {got['numberSet']!r}"
    assert got["nothing"] == {"NULL": None}, f"toNull gave {got['nothing']!r}"
    assert got["values"] == {
        "label": {"S": words[0]},
        "count": {"N": count},
        "flag": {"BOOL": True},
    }, f"toMapValues gave {got['values']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
