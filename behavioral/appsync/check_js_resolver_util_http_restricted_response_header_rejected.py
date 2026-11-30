"""js-resolver-util-http-restricted-response-header-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-resolver-util-http-restricted-response-header-rejected"
GROUP = "data-plane"
SERVICES = ["appsync"]

_SCHEMA = """
type Query {
  stamp(note: String!): String
}
"""

# Four custom headers AWS accepts and one under the reserved x-amz- prefix.
_CODE = """import { util } from '@aws-appsync/utils';

export function request(ctx) {
  util.http.addResponseHeader('x-sim-note', ctx.args.note);
  util.http.addResponseHeaders({ 'x-sim-count': 7, 'x-sim-meta': { kind: 'probe' } });
  util.http.addResponseHeader('x-amz-sim-note', ctx.args.note);
  util.http.addResponseHeader('x-amzsim-note', ctx.args.note);
  return { payload: ctx.args.note };
}

export function response(ctx) {
  return 'stamped:' + ctx.result;
}
"""

_QUERY = "query Q($n: String!) { stamp(note: $n) }"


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


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """util.http.addResponseHeader in an APPSYNC_JS resolver puts custom headers on the HTTP answer,
    but a name under the reserved x-amz- prefix is withheld and reported as a ResponseHeaderError.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/http-helpers-in-utils-http-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-jshttp-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id, description="sim2real http caller")["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _await_schema(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="header_source", type="NONE")
    ctx.on_cleanup(
        _ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="header_source"))
    )
    appsync.create_resolver(
        apiId=api_id,
        typeName="Query",
        fieldName="stamp",
        dataSourceName="header_source",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
        code=_CODE,
    )
    ctx.on_cleanup(
        _ignore_missing(
            lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="stamp")
        )
    )

    note = ctx.unique_name("note")
    resp = _ask(ctx, api["uris"]["GRAPHQL"], key_id, {"n": note})
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text!r}"
    body = resp.json()
    headers = {k.lower(): v for k, v in resp.headers.items()}

    assert body.get("data") == {"stamp": f"stamped:{note}"}, f"the field answered {body.get('data')!r}"

    assert headers.get("x-sim-note") == note, f"x-sim-note header was {headers.get('x-sim-note')!r}"
    assert headers.get("x-sim-count") == "7", f"x-sim-count header was {headers.get('x-sim-count')!r}"
    meta = headers.get("x-sim-meta")
    assert meta is not None and json.loads(meta) == {"kind": "probe"}, (
        f"an object value should arrive as its JSON text; x-sim-meta was {meta!r}"
    )
    # Only the exact x-amz- prefix is reserved; its neighbour without the hyphen is served.
    assert headers.get("x-amzsim-note") == note, (
        f"x-amzsim-note header was {headers.get('x-amzsim-note')!r}"
    )

    assert "x-amz-sim-note" not in headers, (
        f"the reserved header reached the caller: {headers.get('x-amz-sim-note')!r}"
    )
    errors = body.get("errors") or []
    got = [(e.get("path"), e.get("errorType"), e.get("message")) for e in errors]
    want = [
        (
            ["stamp"],
            "ResponseHeaderError",
            "The header name x-amz-sim-note is restricted and cannot be included as a custom header.",
        )
    ]
    assert got == want, f"the response's errors were {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
