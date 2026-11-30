"""graphql-js-append-error-keeps-data-and-filters-error-data-by-selection."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-js-append-error-keeps-data-and-filters-error-data-by-selection"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SCHEMA = """
type Parcel {
  sku: ID!
  label: String
  weight: Int
}
type Query {
  kept: Parcel
  halted: Parcel
}
schema { query: Query }
"""

# Selects two of Parcel's three fields, so the error `data` must drop `weight`.
QUERY = "query Parcels { kept { sku label } halted { sku label } }"

RESULT = {"sku": "p-100", "label": "boxed", "weight": 7}
ERROR_DATA = {"sku": "p-100", "label": "flagged", "weight": 99}
ERROR_INFO = {"reason": "manual-review", "weight": 99}

APPEND_CODE = f"""
import {{ util }} from '@aws-appsync/utils';
export function request(ctx) {{
  return {{ payload: {json.dumps(RESULT)} }};
}}
export function response(ctx) {{
  util.appendError('parcel needs review', 'ParcelReview', {json.dumps(ERROR_DATA)}, {json.dumps(ERROR_INFO)});
  return ctx.result;
}}
"""

HALT_CODE = f"""
import {{ util }} from '@aws-appsync/utils';
export function request(ctx) {{
  return {{ payload: {json.dumps(RESULT)} }};
}}
export function response(ctx) {{
  util.error('parcel stopped', 'ParcelStop', {json.dumps(ERROR_DATA)}, {json.dumps(ERROR_INFO)});
  return ctx.result;
}}
"""

JS = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}


def _guard(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _wait_for(read, done, what, budget_s=150.0):
    stop = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last={result!r}")
        time.sleep(2.0)


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, key):
    body = json.dumps({"query": QUERY}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        text = exc.read()
        try:
            return exc.code, json.loads(text or b"{}")
        except ValueError:
            return exc.code, {"unparsed": text.decode(errors="replace")}
    except (urllib.error.URLError, OSError) as exc:
        return None, str(exc)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JS resolver's util.appendError keeps the field's data and adds an entry whose data is cut to
    the selection set and whose errorInfo is not; util.error on a sibling nulls that field instead.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    svc = ctx.client("appsync")
    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-jsappend-"),
        authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))

    svc.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(
        lambda: svc.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "ACTIVE", "FAILED"),
        "schema creation to finish",
    )
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    source = svc.create_data_source(apiId=api_id, name="inline", type="NONE")["dataSource"]["name"]
    for field, code in (("kept", APPEND_CODE), ("halted", HALT_CODE)):
        svc.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=source,
            runtime=JS, code=code,
        )
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, doc = _wait_for(
        lambda: _post(ctx, url, key),
        lambda r: r[0] == 200 and isinstance(r[1], dict) and isinstance(r[1].get("data"), dict),
        "the query to be executed",
    )
    assert status == 200, f"expected HTTP 200 for resolver errors, got {status} {doc!r}"
    assert doc["data"] == {"kept": {"sku": "p-100", "label": "boxed"}, "halted": None}, (
        f"expected appendError to keep `kept` and util.error to null `halted`, got {doc['data']!r}"
    )

    errors = doc.get("errors")
    assert isinstance(errors, list) and len(errors) == 2, f"expected two error entries, got {errors!r}"
    by_path = {tuple(e.get("path") or ()): e for e in errors}
    assert set(by_path) == {("kept",), ("halted",)}, f"expected one entry per field, got {errors!r}"

    filtered = {"sku": "p-100", "label": "flagged"}
    for field, kind, message in (("kept", "ParcelReview", "parcel needs review"),
                                 ("halted", "ParcelStop", "parcel stopped")):
        entry = by_path[(field,)]
        got = (entry.get("errorType"), entry.get("message"), entry.get("data"), entry.get("errorInfo"))
        want = (kind, message, filtered, ERROR_INFO)
        assert got == want, (
            f"{field}: expected (errorType, message, data cut to the selection, errorInfo whole) "
            f"{want!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
