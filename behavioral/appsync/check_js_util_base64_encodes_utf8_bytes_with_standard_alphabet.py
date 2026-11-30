"""js-util-base64-encodes-utf8-bytes-with-standard-alphabet."""
from __future__ import annotations

import base64
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-base64-encodes-utf8-bytes-with-standard-alphabet"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Coded {
  encoded: String
  decoded: String
}

type Query {
  code(text: String!, blob: String!): Coded
}

schema {
  query: Query
}
"""

_RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return {
    payload: {
      encoded: util.base64Encode(ctx.args.text),
      decoded: util.base64Decode(ctx.args.blob),
    },
  };
}
export function response(ctx) {
  return ctx.result;
}
"""

_QUERY = "query C($text: String!, $blob: String!) { code(text: $text, blob: $blob) { encoded decoded } }"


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


def _code(ctx, url: str, key: str, text: str, blob: str, budget_s: float = 90.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        resp = requests.post(
            url,
            json={"query": _QUERY, "variables": {"text": text, "blob": blob}},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=20,
        )
        assert resp.status_code == 200, f"POST answered {resp.status_code}: {resp.text[:300]!r}"
        body = resp.json()
        if (body.get("data") or {}).get("code") is not None:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"code never answered: {body!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.base64Encode encodes a string's UTF-8 bytes with the standard alphabet and '=' padding,
    and util.base64Decode gives back the original text, multibyte characters included.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-b64-"),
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
        fieldName="code",
        dataSourceName="passthrough",
        runtime=_RUNTIME,
        code=_CODE,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # "??>" and "???" reach the '+' and '/' symbols; the lengths cover two, one and no pad chars.
    marker = ctx.unique_name("m")
    samples = ["a", "ab", "??>", "???", f"café 漢 {marker}"]
    for text in samples:
        blob = base64.b64encode(text.encode("utf-8")).decode("ascii")
        body = _code(ctx, url, key, text, blob)
        assert "errors" not in body, f"{text!r}: the query returned errors {body['errors']!r}"
        got = body["data"]["code"]
        assert got == {"encoded": blob, "decoded": text}, (
            f"{text!r}: expected encoded {blob!r} and the text back, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
