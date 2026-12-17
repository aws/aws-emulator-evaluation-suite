"""js-util-error-on-one-list-element-nulls-only-its-field."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-error-on-one-list-element-nulls-only-its-field"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SDL = """
type Crate {
  code: String!
  note: String
}

type Query {
  crates(codes: [String!]!, hold: String!): [Crate]
}
"""

RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}

LIST_CODE = """
export function request(ctx) {
  return { payload: ctx.args.codes.map((c) => ({ code: c, held: c === ctx.args.hold })) };
}
export function response(ctx) {
  return ctx.result;
}
"""

NOTE_CODE = """
import { util } from '@aws-appsync/utils';
export function request(ctx) {
  if (ctx.source.held) {
    util.error(`crate ${ctx.source.code} is on hold`, 'CrateHeld');
  }
  return { payload: `cleared ${ctx.source.code}` };
}
export function response(ctx) {
  return ctx.result;
}
"""

CODES = ["k1", "k2", "k3"]


def _query(hold):
    return 'query { crates(codes: ["k1", "k2", "k3"], hold: "%s") { code note } }' % hold


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _graphql(ctx, url, key, query):
    """POST one GraphQL query with the API key; returns (status, body)."""
    target, extra = ctx.endpoint_route(url)
    req = urllib.request.Request(
        target,
        data=json.dumps({"query": query}).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


def _schema_ready(appsync, api_id):
    """Polls the schema build to its terminal state and requires SUCCESS."""
    deadline = time.monotonic() + 120
    while True:
        st = appsync.get_schema_creation_status(apiId=api_id)
        if st["status"] in ("SUCCESS", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"schema build did not finish in 120 s: {st!r}")
        time.sleep(2)
    assert st["status"] == "SUCCESS", f"schema build ended {st['status']!r}: {st.get('details')!r}"


def _first_answer(ctx, url, key, query):
    """Sends ``query`` until the new API key is accepted; returns the first 200 answer."""
    last = None
    for attempt in range(10):
        last = _graphql(ctx, url, key, query)
        if last[0] == 200 and isinstance(last[1].get("data"), dict):
            return last
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the GraphQL endpoint never answered the query: {last!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.error in a field resolver of one list element nulls that element's field alone and
    reports one entry whose path carries the list index; the other elements keep their values.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-list-error-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="Local", type="NONE")
    for type_name, field, code in (("Query", "crates", LIST_CODE), ("Crate", "note", NOTE_CODE)):
        appsync.create_resolver(
            apiId=api_id,
            typeName=type_name,
            fieldName=field,
            dataSourceName="Local",
            runtime=RUNTIME,
            code=code,
        )

    key = appsync.create_api_key(apiId=api_id, description="sim2real list element error")["apiKey"]["id"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id, k=key: appsync.delete_api_key(apiId=a, id=k), "NotFoundException")
    )

    # Control: no element is held, so every note resolves and no error is reported.
    status, body = _first_answer(ctx, url, key, _query("none"))
    assert status == 200 and "errors" not in body, f"control query must be clean: {status!r} {body!r}"
    expected_clear = [{"code": c, "note": f"cleared {c}"} for c in CODES]
    assert body["data"].get("crates") == expected_clear, (
        f"control list must resolve every note, got {body['data'].get('crates')!r}"
    )

    status, body = _graphql(ctx, url, key, _query("k2"))
    assert status == 200, f"a field error must not fail the request: HTTP {status!r} {body!r}"
    crates = (body.get("data") or {}).get("crates")
    expected = [
        {"code": "k1", "note": "cleared k1"},
        {"code": "k2", "note": None},
        {"code": "k3", "note": "cleared k3"},
    ]
    assert crates == expected, f"only element 1's note may be nulled, got {crates!r}"

    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"exactly one entry expected: {errors!r}"
    err = errors[0]
    got = (err.get("path"), err.get("errorType"), err.get("message"))
    assert got == (["crates", 1, "note"], "CrateHeld", "crate k2 is on hold"), (
        f"the entry must name the held element's field by list index: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
