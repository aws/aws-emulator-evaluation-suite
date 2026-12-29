"""js-escape-javascript-escapes-quotes-slashes-and-controls."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-escape-javascript-escapes-quotes-slashes-and-controls"
GROUP = "js-string-utilities"
SERVICES = ["appsync"]

_SDL = """
type Query {
  escaped(text: String): String
}
"""
_CODE = """export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  return util.escapeJavaScript(ctx.args.text);
}
"""
_QUERY = "query Escape($text: String) { escaped(text: $text) }"
_RAW = "say \"hi\" & it's a/b\\c\n\tend"
_ESCAPED = "say \\\"hi\\\" & it\\'s a\\/b\\\\c\\n\\tend"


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


def _apply_schema(appsync, api_id: str) -> None:
    """Submit the schema and poll its creation to a terminal status."""
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema creation still {state['status']!r} after 120 s"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"


def _escape(ctx, url: str, key: str, text: str) -> tuple[int, dict]:
    """Ask the API to escape ``text``; only a 401 from a key that is not live yet is retried."""
    status, body = 0, {}
    for attempt in range(8):
        resp = requests.post(
            url, json={"query": _QUERY, "variables": {"text": text}},
            headers={"Content-Type": "application/json", "x-api-key": key},
            verify=ctx.http_verify, timeout=30,
        )
        status, body = resp.status_code, resp.json()
        if status != 401:
            break
        time.sleep(min(2 ** attempt, 8))
    return status, body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "plane:data",
      "dp:endpoint")
def run(ctx) -> None:
    """util.escapeJavaScript backslash-escapes double and single quotes, the forward slash, the
    backslash, newline and tab, and leaves other ASCII text as it is.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsescape-")[:60], authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _apply_schema(appsync, api_id)
    source = ctx.unique_name("sim2real_jsescape_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="escaped", dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="escaped"),
        "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    plain = _escape(ctx, url, key, "plain words 42")
    assert plain == (200, {"data": {"escaped": "plain words 42"}}), (
        f"text with nothing to escape answered {plain!r}"
    )
    escaped = _escape(ctx, url, key, _RAW)
    assert escaped == (200, {"data": {"escaped": _ESCAPED}}), (
        f"escaping {_RAW!r} answered {escaped!r}, expected {_ESCAPED!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
