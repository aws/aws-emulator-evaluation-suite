"""vtl-util-qr-silences-map-put-in-response-template."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-qr-silences-map-put-in-response-template"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Outcome {
  silentPut: String
  echoedPut: String
  current: String
  silentRemove: String
  remaining: Int
}
type Query {
  outcome(first: String!, second: String!): Outcome
}
schema { query: Query }
"""

# The request side only hands control to the response template, where the map work happens.
_REQ = '{"version": "2018-05-29", "payload": {}}'

# Map.put returns the previous value: wrapped in $util.qr it renders nothing, unwrapped it renders.
_RESP = """#set($slots = {})
{
  "silentPut": "$util.qr($slots.put('k', $ctx.args.first))",
  "echoedPut": "$slots.put('k', $ctx.args.second)",
  "current": "$slots.k",
  "silentRemove": "$util.qr($slots.remove('k'))",
  "remaining": $slots.size()
}"""

_QUERY = (
    "query Q($a: String!, $b: String!) { outcome(first: $a, second: $b) "
    "{ silentPut echoedPut current silentRemove remaining } }"
)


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


def _served(ctx, url: str, key: str, variables: dict, budget_s: float = 90.0) -> dict:
    """POST the query until the new key is accepted and the field resolves to an object."""
    end = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": _QUERY, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        if resp.status_code != 401:
            assert resp.status_code == 200, f"POST /graphql gave {resp.status_code}: {resp.text[:300]!r}"
            body = resp.json()
            if (body.get("data") or {}).get("outcome") is not None or body.get("errors"):
                return body
        assert time.monotonic() < end, f"no resolved answer within {budget_s}s: {resp.text[:300]!r}"
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """In a VTL response template $util.qr runs Map.put and Map.remove yet renders nothing, while
    the same put left unwrapped renders the value it replaced into the GraphQL result.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-qrput-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="localonly", type="NONE")
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="outcome",
        dataSourceName="localonly",
        requestMappingTemplate=_REQ,
        responseMappingTemplate=_RESP,
    )

    token = ctx.unique_name("v").replace("-", "")
    first, second = f"{token}one", f"{token}two"
    body = _served(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key, {"a": first, "b": second})
    assert not body.get("errors"), f"the response template raised errors: {body['errors']!r}"
    got = body["data"]["outcome"]

    assert got["silentPut"] == "", f"$util.qr around put rendered {got['silentPut']!r}, want ''"
    assert got["echoedPut"] == first, (
        f"an unwrapped put should render the value it replaced {first!r}; got {got['echoedPut']!r}"
    )
    assert got["current"] == second, f"the map held {got['current']!r} after both puts, want {second!r}"
    assert got["silentRemove"] == "", f"$util.qr around remove rendered {got['silentRemove']!r}"
    assert got["remaining"] == 0, f"the wrapped remove left {got['remaining']!r} entries, want 0"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
