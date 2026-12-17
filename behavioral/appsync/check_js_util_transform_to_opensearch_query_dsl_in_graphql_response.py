"""js-util-transform-to-opensearch-query-dsl-in-graphql-response."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-transform-to-opensearch-query-dsl-in-graphql-response"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  combined(low: Int!, high: Int!, skip: Int!, title: String!): String
  single(title: String!): String
}
schema { query: Query }
"""

# Two conditions per field (AND within the field, AND across fields) against one condition.
_COMBINED = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  const a = ctx.args;
  return util.transform.toElasticsearchQueryDSL({
    upvotes: { ne: a.skip, range: [a.low, a.high] },
    title: { eq: a.title, wildcard: a.title + '*' },
  });
}
"""

_SINGLE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  return util.transform.toElasticsearchQueryDSL({ title: { eq: ctx.args.title } });
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _gone_ok(undo):
    """Cleanup that accepts NotFoundException as already deleted and raises anything else."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_ready(appsync, api_id: str, budget_s: float = 120.0) -> None:
    end = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < end, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(1.5)


def _dsl(ctx, url: str, key: str, query: str, field: str, budget_s: float = 90.0) -> dict:
    """The DSL ``field`` returns as JSON text, parsed, once the key and the resolver are live."""
    end = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url, json={"query": query}, headers={"x-api-key": key},
            verify=ctx.http_verify, timeout=20,
        )
        if resp.status_code != 401:
            assert resp.status_code == 200, f"POST /graphql gave {resp.status_code}: {resp.text[:300]!r}"
            body = resp.json()
            assert not body.get("errors"), f"{field} raised errors: {body['errors']!r}"
            text = (body.get("data") or {}).get(field)
            if text is not None:
                assert isinstance(text, str), f"{field} should be JSON text, got {text!r}"
                return json.loads(text)
        assert time.monotonic() < end, f"{field} unresolved after {budget_s}s: {resp.text[:300]!r}"
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.transform.toElasticsearchQueryDSL turns ne, range, eq and wildcard conditions into nested
    bool must clauses (ne as must_not match, a string eq as a match on its .keyword
    subfield); a lone eq is that bare match clause with no bool wrapper.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/transformation-helpers-in-utils-transform-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-osdsl-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="localonly", type="NONE")
    for field, code in (("combined", _COMBINED), ("single", _SINGLE)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field,
            dataSourceName="localonly", runtime=_RUNTIME, code=code,
        )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    title = ctx.unique_name("t").replace("-", "")
    low, high, skip = 11, 47, 23
    combined = _dsl(
        ctx, url, key,
        f'{{ combined(low: {low}, high: {high}, skip: {skip}, title: "{title}") }}', "combined",
    )
    want_combined = {"bool": {"must": [
        {"bool": {"must": [
            {"bool": {"must_not": {"match": {"upvotes": skip}}}},
            {"range": {"upvotes": {"gte": low, "lte": high}}},
        ]}},
        {"bool": {"must": [
            {"match": {"title.keyword": title}},
            {"wildcard": {"title": f"{title}*"}},
        ]}},
    ]}}
    assert combined == want_combined, f"combined DSL was {combined!r}, expected {want_combined!r}"

    single = _dsl(ctx, url, key, f'{{ single(title: "{title}") }}', "single")
    want_single = {"match": {"title.keyword": title}}
    assert single == want_single, f"single-condition DSL was {single!r}, expected {want_single!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
