"""js-util-http-null-response-header-value-rejected."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-http-null-response-header-value-rejected"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SDL = """
type Query {
  label(text: String!, absent: String): String
}
"""

# The same call twice: once with a string argument, once with an argument the query sets to null.
_HANDLER = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  util.http.addResponseHeader('x-sim2real-given', ctx.args.text);
  util.http.addResponseHeader('x-sim2real-absent', ctx.args.absent);
  return { payload: ctx.args.text };
}

export function response(ctx) {
  return `label:${ctx.result}`;
}
"""

_DOCUMENT = "query L($text: String!, $absent: String) { label(text: $text, absent: $absent) }"


def _unless_gone(undo):
    """Run ``undo``; AppSync answers NotFoundException once the resource is already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _go


def _schema_active(appsync, api_id: str, limit_s: float = 120.0) -> None:
    stop = time.monotonic() + limit_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema refused: {state.get('details')!r}"
        assert time.monotonic() < stop, f"schema still {state['status']!r} after {limit_s}s"
        time.sleep(2)


def _unserved(answer) -> bool:
    """A resolver just created can answer a null field with no errors until it propagates."""
    if answer.status_code != 200:
        return False
    body = answer.json()
    return "errors" not in body and all(v is None for v in (body.get("data") or {}).values())


def _send(ctx, graphql_url: str, key: str, variables: dict):
    """POST the document, retrying only while a new key (401) or resolver is still propagating."""
    for attempt in range(8):
        answer = requests.post(
            ctx.endpoint_url(graphql_url),
            json={"query": _DOCUMENT, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if answer.status_code != 401 and not _unserved(answer):
            return answer
        time.sleep(min(2**attempt, 8))
    raise AssertionError(f"the field was still not served: HTTP {answer.status_code} {answer.text!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """util.http.addResponseHeader with a null value sends no header and reports a ResponseHeaderError,
    while the same call with a string value is served and the field still resolves.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/http-helpers-in-utils-http-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-nullhdr-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key = appsync.create_api_key(apiId=api_id, description="sim2real null header value")["apiKey"]["id"]
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    _schema_active(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="label_none", type="NONE")
    ctx.on_cleanup(_unless_gone(lambda: appsync.delete_data_source(apiId=api_id, name="label_none")))
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="label",
        dataSourceName="label_none",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_HANDLER,
    )
    ctx.on_cleanup(
        _unless_gone(lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="label"))
    )

    text = "4321"
    answer = _send(ctx, api["uris"]["GRAPHQL"], key, {"text": text, "absent": None})
    assert answer.status_code == 200, f"HTTP {answer.status_code}: {answer.text!r}"
    body = answer.json()
    assert body.get("data") == {"label": f"label:{text}"}, f"the field answered {body.get('data')!r}"

    served = answer.headers.get("x-sim2real-given")
    assert served == text, f"the header with a string value was {served!r}, expected {text!r}"
    assert "x-sim2real-absent" not in answer.headers, (
        f"the null-valued header was sent as {answer.headers.get('x-sim2real-absent')!r}"
    )

    errors = [(e.get("errorType"), e.get("message"), e.get("path")) for e in body.get("errors", [])]
    assert errors == [("ResponseHeaderError", "Cannot add a header with null value for key x-sim2real-absent.", ["label"])], (
        f"the response's errors were {errors!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
