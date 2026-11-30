"""vtl-util-isnull-separates-null-argument-from-empty-string."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vtl-util-isnull-separates-null-argument-from-empty-string"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Verdict {
  nullish: Boolean
  nullOrEmpty: Boolean
}

type Query {
  inspect(text: String): Verdict
}

schema {
  query: Query
}
"""

# The NONE data source hands the request payload back as ctx.result.
_REQUEST_VTL = """{
  "version": "2018-05-29",
  "payload": {
    "nullish": $util.isNull($ctx.args.text),
    "nullOrEmpty": $util.isNullOrEmpty($ctx.args.text)
  }
}"""

_RESPONSE_VTL = "$util.toJson($ctx.result)"

_QUERY = "query Inspect($text: String) { inspect(text: $text) { nullish nullOrEmpty } }"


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


def _post(ctx, url: str, key: str, variables: dict) -> dict:
    resp = requests.post(
        url,
        json={"query": _QUERY, "variables": variables},
        headers={"x-api-key": key},
        verify=ctx.http_verify,
        timeout=20,
    )
    assert resp.status_code == 200, f"GraphQL POST answered {resp.status_code}: {resp.text[:300]!r}"
    return resp.json()


def _first_answer(ctx, url: str, key: str, variables: dict, budget_s: float = 90.0) -> dict:
    """The first response carrying data; a resolver just attached can take a moment to serve."""
    deadline = time.monotonic() + budget_s
    while True:
        body = _post(ctx, url, key, variables)
        if (body.get("data") or {}).get("inspect") is not None:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"the resolver never answered: {body!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.isNull is true for an explicit null and an omitted argument but false for "",
    which only its neighbour $util.isNullOrEmpty treats as empty.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/utility-helpers-in-util.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-isnull-"),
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
        fieldName="inspect",
        dataSourceName="passthrough",
        requestMappingTemplate=_REQUEST_VTL,
        responseMappingTemplate=_RESPONSE_VTL,
    )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    cases = [
        ("a word", {"text": "word"}, {"nullish": False, "nullOrEmpty": False}),
        ("an empty string", {"text": ""}, {"nullish": False, "nullOrEmpty": True}),
        ("an explicit null", {"text": None}, {"nullish": True, "nullOrEmpty": True}),
        ("an omitted argument", {}, {"nullish": True, "nullOrEmpty": True}),
    ]
    for label, variables, expected in cases:
        body = _first_answer(ctx, url, key, variables)
        assert "errors" not in body, f"{label}: the query returned errors {body['errors']!r}"
        got = body["data"]["inspect"]
        assert got == expected, f"{label}: expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
