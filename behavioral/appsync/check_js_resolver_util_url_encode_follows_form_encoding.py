"""js-resolver-util-url-encode-follows-form-encoding."""
from __future__ import annotations

import json
import time
import urllib.parse

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-util-url-encode-follows-form-encoding"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SCHEMA = """
type Query {
  form(plain: String!, encoded: String!): String
}
"""

_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  return { payload: ctx.args };
}

export function response(ctx) {
  const a = ctx.result;
  const encoded = util.urlEncode(a.plain);
  return JSON.stringify({
    encoded: encoded,
    roundTrip: util.urlDecode(encoded),
    decoded: util.urlDecode(a.encoded),
  });
}
"""

_QUERY = "query Q($p: String!, $e: String!) { form(plain: $p, encoded: $e) }"


def _form_encode(text: str) -> str:
    """application/x-www-form-urlencoded over UTF-8: only letters, digits and .-*_ stay literal."""
    return urllib.parse.quote_plus(text, safe="*").replace("~", "%7E")


def _ignore_missing(undo):
    """A cleanup for ``undo``; AppSync's NotFoundException means it is already gone."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _await_schema(appsync, api_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        if state["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {state.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {state['status']!r} after {budget_s}s")
        time.sleep(2)


def _ask(ctx, url, key, variables):
    """POST the query; a key that has not reached the edge yet answers 401, so retry that only."""
    for attempt in range(8):
        resp = requests.post(
            ctx.endpoint_url(url),
            json={"query": _QUERY, "variables": variables},
            headers={"x-api-key": key},
            verify=ctx.http_verify,
            timeout=30,
        )
        if resp.status_code != 401:
            return resp
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"API key still refused after retries: {resp.status_code} {resp.text!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """util.urlEncode in an APPSYNC_JS resolver form-encodes UTF-8 (space to +, ~ escaped, * kept)
    and util.urlDecode inverts it, both on values sent in the query.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jsurl-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real url caller")["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="form_source", type="NONE")
    ctx.on_cleanup(
        _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="form_source"))
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="form",
        dataSourceName="form_source",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE,
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="form")
        )
    )

    token = ctx.unique_name("t")
    plain = f"q={token}&next=a b/caf\u00e9~*'!(x).-_"
    second = f"{token} r\u00e9sum\u00e9 & 50% + more"
    encoded_second = _form_encode(second)
    resp = _ask(ctx, api["uris"]["GRAPHQL"], key_id, {"p": plain, "e": encoded_second})
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text!r}"
    body = resp.json()
    assert "errors" not in body, f"the query answered errors: {body.get('errors')!r}"
    got = json.loads(body["data"]["form"])

    want = _form_encode(plain)
    assert got["encoded"] == want, f"urlEncode({plain!r}) gave {got['encoded']!r}, expected {want!r}"
    assert " " not in got["encoded"] and "+" in got["encoded"], (
        f"a space should encode as '+': {got['encoded']!r}"
    )
    assert got["roundTrip"] == plain, f"urlDecode(urlEncode(x)) gave {got['roundTrip']!r}"
    assert got["decoded"] == second, (
        f"urlDecode({encoded_second!r}) gave {got['decoded']!r}, expected {second!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
