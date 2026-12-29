"""js-resolver-try-catch-rejected-json-parse-blank-served."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-try-catch-rejected-json-parse-blank-served"
GROUP = "js-language-subset"
SERVICES = ["appsync"]

_SDL = """
type Query {
  label(doc: String): String
}
"""
_TRY_CODE = """export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  try {
    return JSON.parse(ctx.args.doc).label;
  } catch (problem) {
    return 'unreadable';
  }
}
"""
_GUARDED_CODE = """export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  const parsed = JSON.parse(ctx.args.doc);
  return JSON.stringify({ kind: typeof parsed, value: parsed });
}
"""
_QUERY = "query Label($doc: String) { label(doc: $doc) }"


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


def _refused(fn) -> ClientError:
    """The ClientError ``fn`` raises; an unexpected success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _schema(appsync, api_id: str) -> None:
    """Submit the schema and poll until its creation reaches a terminal status."""
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema creation still {state['status']!r} after 120 s"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"


def _label(ctx, url: str, key: str, doc: str) -> tuple[int, dict]:
    """Query ``label`` for ``doc``; only a 401 from a key that is not live yet is retried."""
    status, body = 0, {}
    for attempt in range(8):
        resp = requests.post(
            url, json={"query": _QUERY, "variables": {"doc": doc}},
            headers={"Content-Type": "application/json", "x-api-key": key},
            verify=ctx.http_verify, timeout=30,
        )
        status, body = resp.status_code, resp.json()
        if status != 401:
            break
        time.sleep(min(2 ** attempt, 8))
    return status, body


def _parse_result(ctx, url: str, key: str, doc: str) -> dict:
    """The type and value JSON.parse produced for ``doc``, as the resolver serialised them."""
    status, body = _label(ctx, url, key, doc)
    assert status == 200 and "errors" not in body, f"the query for {doc!r} answered {status} {body!r}"
    return json.loads(body["data"]["label"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """APPSYNC_JS refuses resolver code with try/catch and attaches nothing; the unguarded neighbour
    serves JSON.parse's result, an object for a JSON document and a blank string for other text.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jstry-")[:60], authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _schema(appsync, api_id)
    source = ctx.unique_name("sim2real_jstry_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    runtime = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
    # registered first: a target that wrongly accepts the try code leaves a resolver behind
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="label"),
        "NotFoundException"))

    exc = _refused(lambda: appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="label", dataSourceName=source,
        runtime=runtime, code=_TRY_CODE,
    ))
    got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
           exc.response.get("reason"), exc.response.get("detail"))
    lint = {"errorType": "LINT_ERROR",
            "value": "code.js(6,3): error @aws-appsync/no-try: Try statements are not supported.",
            "location": {"line": 6, "column": 3, "span": -1}}
    assert got == ("BadRequestException", "The code contains one or more errors.", "CODE_ERROR",
                   {"codeErrors": [lint]}), (
        f"the try/catch code was refused as {got!r}"
    )
    gone = _refused(lambda: appsync.get_resolver(apiId=api_id, typeName="Query", fieldName="label"))
    read = (gone.response["Error"]["Code"], gone.response["Error"].get("Message"))
    assert read == ("NotFoundException", "No resolver found."), (
        f"the field read back after the refusal as {read!r}"
    )

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="label", dataSourceName=source,
        runtime=runtime, code=_GUARDED_CODE,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    parsed = _parse_result(ctx, url, key, json.dumps({"label": "kite"}))
    assert parsed == {"kind": "object", "value": {"label": "kite"}}, (
        f"JSON.parse of a JSON document served {parsed!r}"
    )
    blank = _parse_result(ctx, url, key, "kite, not a document")
    assert blank == {"kind": "string", "value": ""}, (
        f"JSON.parse of text that is not JSON served {blank!r}, not a blank string"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
