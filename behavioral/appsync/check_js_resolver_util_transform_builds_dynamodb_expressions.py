"""js-resolver-util-transform-builds-dynamodb-expressions."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-util-transform-builds-dynamodb-expressions"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SCHEMA = """
type Query {
  expressions(status: String!, low: Int!, high: Int!, prefix: String!): String
}
"""

_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args };
}

export function response(ctx) {
  const a = ctx.result;
  return JSON.stringify({
    filter: util.transform.toDynamoDBFilterExpression({
      status: { eq: a.status },
      size: { between: [a.low, a.high] },
      title: { beginsWith: a.prefix },
    }),
    condition: util.transform.toDynamoDBConditionExpression({
      owner: { attributeExists: true },
      n: { gt: a.low },
    }),
  });
}
"""

_QUERY = (
    "query Q($s: String!, $l: Int!, $h: Int!, $p: String!) "
    "{ expressions(status: $s, low: $l, high: $h, prefix: $p) }"
)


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """util.transform in an APPSYNC_JS resolver turns filter and condition objects into DynamoDB
    expression JSON text: AND-joined clauses, #name placeholders and typed :value placeholders.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/transformation-helpers-in-utils-transform-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsxform-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real xform caller")["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="expr_source", type="NONE")
    ctx.on_cleanup(
        _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="expr_source"))
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="expressions",
        dataSourceName="expr_source",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE,
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="expressions")
        )
    )

    status = ctx.unique_name("open")
    low, high, prefix = 2, 9, "draft-"
    resp = _ask(
        ctx, api["uris"]["GRAPHQL"], key_id, {"s": status, "l": low, "h": high, "p": prefix}
    )
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text!r}"
    body = resp.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    out = json.loads(body["data"]["expressions"])

    assert isinstance(out["filter"], str), f"the filter helper should return JSON text: {out!r}"
    assert isinstance(out["condition"], str), f"the condition helper should return JSON text: {out!r}"
    flt = json.loads(out["filter"])
    cond = json.loads(out["condition"])

    want_filter = {
        "expression": (
            "(#status = :status_eq) AND (#size BETWEEN :size_between_start AND :size_between_end)"
            " AND (begins_with(#title,:title_beginsWith))"
        ),
        "expressionNames": {"#status": "status", "#size": "size", "#title": "title"},
        "expressionValues": {
            ":status_eq": {"S": status},
            ":size_between_start": {"N": low},
            ":size_between_end": {"N": high},
            ":title_beginsWith": {"S": prefix},
        },
    }
    assert flt == want_filter, f"toDynamoDBFilterExpression gave {flt!r}"

    want_condition = {
        "expression": "(attribute_exists(#owner)) AND (#n > :n_gt)",
        "expressionNames": {"#owner": "owner", "#n": "n"},
        "expressionValues": {":n_gt": {"N": low}},
    }
    assert cond == want_condition, f"toDynamoDBConditionExpression gave {cond!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
