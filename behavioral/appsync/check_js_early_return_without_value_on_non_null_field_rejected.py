"""js-early-return-without-value-on-non-null-field-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-early-return-without-value-on-non-null-field-rejected"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Query {
  strict(value: String): String!
  lenient(value: String): String
}
schema { query: Query }
"""

# With a value the handler returns it early; without one it returns early with nothing.
# The response handler would tag its output, so an untagged value proves it was skipped.
_CODE = """import { runtime } from '@aws-appsync/utils';
export function request(ctx) {
  if (ctx.args.value) {
    runtime.earlyReturn(ctx.args.value);
  }
  runtime.earlyReturn();
  return { payload: 'unreached' };
}
export function response(ctx) {
  return 'response:' + ctx.result;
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


def _post(ctx, url: str, key: str, query: str) -> dict:
    """One GraphQL POST; a key that is not live yet (401) is retried a bounded number of times."""
    for attempt in range(10):
        resp = requests.post(
            url, json={"query": query}, headers={"x-api-key": key},
            verify=ctx.http_verify, timeout=20,
        )
        if resp.status_code != 401:
            assert resp.status_code == 200, f"POST /graphql gave {resp.status_code}: {resp.text[:300]!r}"
            return resp.json()
        time.sleep(min(2.0 * (attempt + 1), 8.0))
    raise AssertionError(f"the API key was still refused after 10 attempts: {resp.text[:300]!r}")


def _until_value(ctx, url: str, key: str, field: str, value: str, budget_s: float = 90.0) -> dict:
    """Ask ``field`` with ``value`` until its resolver is attached and answers."""
    end = time.monotonic() + budget_s
    while True:
        body = _post(ctx, url, key, f'{{ {field}(value: "{value}") }}')
        if (body.get("data") or {}).get(field) is not None:
            return body
        assert time.monotonic() < end, f"{field} never answered within {budget_s}s: {body!r}"
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """runtime.earlyReturn() with no value resolves the field to null: a nullable field answers null
    with no error, while a non-null field is refused with a GraphQL error and null data.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/runtime-utils-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-earlynull-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)
    appsync.create_data_source(apiId=api_id, name="localonly", type="NONE")
    for field in ("strict", "lenient"):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field,
            dataSourceName="localonly", runtime=_RUNTIME, code=_CODE,
        )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    value = ctx.unique_name("v").replace("-", "")

    # Positive control: both fields return the early value untouched by the response handler.
    for field in ("strict", "lenient"):
        body = _until_value(ctx, url, key, field, value)
        assert not body.get("errors"), f"{field} with a value raised errors: {body['errors']!r}"
        assert body["data"][field] == value, f"{field} returned {body['data'][field]!r}, want {value!r}"

    lenient = _post(ctx, url, key, "{ lenient }")
    assert not lenient.get("errors"), f"the nullable field raised errors: {lenient['errors']!r}"
    assert lenient["data"] == {"lenient": None}, f"the nullable field gave {lenient['data']!r}"

    strict = _post(ctx, url, key, "{ strict }")
    assert strict.get("data") is None, f"a null non-null field still produced data {strict!r}"
    errors = strict.get("errors") or []
    assert len(errors) == 1, f"expected one GraphQL error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = (
        None,
        "Cannot return null for non-nullable type: 'String' within parent 'Query' (/strict)",
        ["strict"],
    )
    assert got == want, f"refusal was {got!r}, expected {want!r}"

    # The same field with a value still answers after the refusal.
    again = _post(ctx, url, key, f'{{ strict(value: "{value}") }}')
    assert again.get("data") == {"strict": value}, f"strict with a value then gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
