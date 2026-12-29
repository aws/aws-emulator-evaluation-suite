"""js-resolver-while-statement-rejected-for-of-served."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-while-statement-rejected-for-of-served"
GROUP = "js-language-subset"
SERVICES = ["appsync"]

_SDL = """
type Query {
  total(values: [Int]): Int
}
"""
_WHILE_CODE = """export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  let sum = 0;
  let at = 0;
  while (at < ctx.args.values.length) {
    sum = sum + ctx.args.values[at];
    at = at + 1;
  }
  return sum;
}
"""
_FOR_OF_CODE = """export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  let sum = 0;
  for (const value of ctx.args.values) {
    sum = sum + value;
  }
  return sum;
}
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _install_schema(appsync, api_id: str) -> None:
    """Submit the schema and poll until its creation finishes."""
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema creation still {state['status']!r} after 120 s"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"


def _ask_total(ctx, url: str, key: str) -> tuple[int, dict]:
    """Query the total of 3, 4 and 5; only a 401 from a key not yet live is retried."""
    status, body = 0, {}
    for attempt in range(8):
        resp = requests.post(
            url, json={"query": "{ total(values: [3, 4, 5]) }"},
            headers={"Content-Type": "application/json", "x-api-key": key},
            verify=ctx.http_verify, timeout=30,
        )
        status, body = resp.status_code, resp.json()
        if status != 401:
            break
        time.sleep(min(2 ** attempt, 8))
    return status, body


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """APPSYNC_JS refuses resolver code holding a while statement and attaches nothing; the same
    sum written as for-of is stored and serves the computed total through the GraphQL endpoint.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jswhile-")[:60], authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _install_schema(appsync, api_id)
    source = ctx.unique_name("sim2real_jswhile_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

    def drop_resolver() -> None:
        appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="total")

    # registered first: a target that wrongly accepts the while code leaves a resolver behind
    ctx.on_cleanup(_teardown(drop_resolver, "NotFoundException"))
    exc = _refusal(lambda: appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="total", dataSourceName=source,
        runtime=runtime, code=_WHILE_CODE,
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
           exc.response.get("reason"), exc.response.get("detail"))
    lint = {"errorType": "LINT_ERROR",
            "value": "code.js(8,3): error @aws-appsync/no-while: While statements are not supported.",
            "location": {"line": 8, "column": 3, "span": -1}}
    assert got == ("BadRequestException", "The code contains one or more errors.", "CODE_ERROR",
                   {"codeErrors": [lint]}), f"the while code was refused as {got!r}"

    gone = _refusal(lambda: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="total"))
    read = (gone.response["Error"]["Code"], gone.response["Error"].get("Message"))
    assert read == ("NotFoundException", "No resolver found."), (
        f"the field read back after the refusal as {read!r}"
    )

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="total", dataSourceName=source,
        runtime=runtime, code=_FOR_OF_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))
    status, body = _ask_total(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key)
    assert (status, body) == (200, {"data": {"total": 12}}), (
        f"the for-of resolver answered {status} {body!r}, expected the total 12"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
