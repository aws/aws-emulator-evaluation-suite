"""vtl-util-isnull-on-nested-input-field-and-blank-neighbour."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-isnull-on-nested-input-field-and-blank-neighbour"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
input Draft {
  label: String
  note: String
}
type Verdict {
  isNull: Boolean
  isNullOrEmpty: Boolean
  isNullOrBlank: Boolean
  fallback: String
}
type Query {
  judge(draft: Draft!): Verdict
}
schema { query: Query }
"""

# Each predicate reads a field one level inside the input object, not a top-level argument.
_REQ = """{
  "version": "2018-05-29",
  "payload": {
    "isNull": $util.isNull($ctx.args.draft.label),
    "isNullOrEmpty": $util.isNullOrEmpty($ctx.args.draft.label),
    "isNullOrBlank": $util.isNullOrBlank($ctx.args.draft.label),
    "fallback": $util.toJson($util.defaultIfNull($ctx.args.draft.label, $ctx.args.draft.note))
  }
}"""

_RESP = "$util.toJson($ctx.result)"

_QUERY = (
    "query J($d: Draft!) { judge(draft: $d) { isNull isNullOrEmpty isNullOrBlank fallback } }"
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


def _judge(ctx, url: str, key: str, draft: dict, budget_s: float = 90.0) -> dict:
    """The resolved verdict for ``draft``, retrying while the key or resolver is not yet live."""
    end = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": _QUERY, "variables": {"d": draft}},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        if resp.status_code != 401:
            assert resp.status_code == 200, f"POST /graphql gave {resp.status_code}: {resp.text[:300]!r}"
            body = resp.json()
            assert not body.get("errors"), f"draft {draft!r} raised errors: {body['errors']!r}"
            verdict = (body.get("data") or {}).get("judge")
            if verdict is not None:
                return verdict
        assert time.monotonic() < end, f"no verdict within {budget_s}s: {resp.text[:300]!r}"
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.isNull on a nested input field is true only when it is omitted or null; "" is caught by
    isNullOrEmpty and whitespace only by isNullOrBlank, and defaultIfNull falls back on null alone.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-isnullnest-"),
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
        fieldName="judge",
        dataSourceName="localonly",
        requestMappingTemplate=_REQ,
        responseMappingTemplate=_RESP,
    )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    note = ctx.unique_name("note").replace("-", "")
    word = ctx.unique_name("word").replace("-", "")
    cases = [
        ("label omitted", {"note": note}, (True, True, True, note)),
        ("label null", {"label": None, "note": note}, (True, True, True, note)),
        ("label empty", {"label": "", "note": note}, (False, True, True, "")),
        ("label blank", {"label": "   ", "note": note}, (False, False, True, "   ")),
        ("label a word", {"label": word, "note": note}, (False, False, False, word)),
    ]
    for label, draft, (is_null, null_or_empty, null_or_blank, fallback) in cases:
        got = _judge(ctx, url, key, draft)
        want = {
            "isNull": is_null,
            "isNullOrEmpty": null_or_empty,
            "isNullOrBlank": null_or_blank,
            "fallback": fallback,
        }
        assert got == want, f"{label}: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
