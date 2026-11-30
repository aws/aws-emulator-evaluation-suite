"""js-response-handler-util-unauthorized-nested-alias-field-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-response-handler-util-unauthorized-nested-alias-field-rejected"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query }
type Ledger {
  holder: String
  balance: Int
}
type Query {
  ledger(tier: String!): Ledger
}
"""
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
LEDGER_CODE = """export function request(ctx) {
  const amounts = { modest: 64, vast: 7340 };
  return { payload: { holder: 'holder-' + ctx.args.tier, balance: amounts[ctx.args.tier] } };
}
export function response(ctx) {
  return ctx.result;
}
"""
# The data source runs first, so the denial happens after the value has been fetched.
BALANCE_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: ctx.source.balance };
}
export function response(ctx) {
  if (ctx.result > 1000) {
    util.unauthorized();
  }
  return ctx.result;
}
"""
QUERY = (
    "query { low: ledger(tier: \"modest\") { holder balance } "
    "high: ledger(tier: \"vast\") { holder balance } }"
)


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _tls(verify):
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _graphql(ctx, url: str, key: str, document: str) -> tuple[int, dict]:
    body = json.dumps({"query": document}).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _schema_ready(appsync, api_id: str) -> None:
    deadline = time.monotonic() + 180
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        if got["status"] == "FAILED":
            raise AssertionError(f"schema was refused: {got.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {got['status']!r} after 180 s")
        time.sleep(2)


def _served(ctx, url: str, key: str) -> tuple[int, dict]:
    """Repeat the query until the balance resolver is serving: only its denial adds an error entry,
    while the default property resolver would return both balances with no error."""
    deadline = time.monotonic() + 90
    while True:
        status, body = _graphql(ctx, url, key, QUERY)
        if status == 200 and body.get("errors"):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the balance resolver never denied a field: {status} {body!r}")
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """util.unauthorized in a nested field's response handler nulls only that field under its alias
    path with one Unauthorized error naming the parent type; the same field under a sibling alias
    whose value passes the rule resolves in the same request.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-nestdeny-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    published = (api.get("uris") or {}).get("GRAPHQL")
    assert published, f"the API published no GRAPHQL uri: {api.get('uris')!r}"
    url = ctx.endpoint_url(published)

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode("utf-8"))
    _schema_ready(appsync, api_id)

    source = "passthrough"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    for type_name, field, code in (
        ("Query", "ledger", LEDGER_CODE), ("Ledger", "balance", BALANCE_CODE),
    ):
        appsync.create_resolver(
            apiId=api_id, typeName=type_name, fieldName=field, kind="UNIT",
            dataSourceName=source, runtime=RUNTIME, code=code,
        )
        ctx.on_cleanup(_teardown(
            lambda t=type_name, f=field: appsync.delete_resolver(
                apiId=api_id, typeName=t, fieldName=f),
            "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real nestdeny")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    # A field-level denial still answers HTTP 200; the poll accepts nothing else.
    _, body = _served(ctx, url, key)
    data = body["data"]
    assert data["low"] == {"holder": "holder-modest", "balance": 64}, (
        f"the passing neighbour must resolve whole, got {data['low']!r}"
    )
    assert data["high"] == {"holder": "holder-vast", "balance": None}, (
        f"only high.balance may be nulled, its parent kept, got {data['high']!r}"
    )
    assert "7340" not in json.dumps(body), (
        f"the denied value fetched before the denial must not reach the caller: {body!r}"
    )
    errors = body.get("errors") or []
    assert len(errors) == 1, f"one field was denied, so one error entry: {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    assert got == (
        "Unauthorized", "Not Authorized to access balance on type Ledger", ["high", "balance"],
    ), f"denial errorType/message/path were {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
