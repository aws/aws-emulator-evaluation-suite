"""js-util-error-data-follows-selection-set-error-info-does-not."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-error-data-follows-selection-set-error-info-does-not"
GROUP = "resolver-errors"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query }
type Part {
  id: String
  label: String
  note: String
}
type Query {
  faulty: Part
  sound: Part
}
"""
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
FAULTY_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: { id: 'sku-7', label: 'gear', note: 'internal' } };
}
export function response(ctx) {
  util.error('stock check failed', 'StockError', ctx.result, { retryable: false, attempts: 3 });
}
"""
SOUND_CODE = """export function request(ctx) {
  return { payload: { id: 'sku-9', label: 'bolt', note: 'spare' } };
}
export function response(ctx) {
  return ctx.result;
}
"""
ERROR_INFO = {"retryable": False, "attempts": 3}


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


def _first_answer(ctx, url: str, key: str, document: str) -> tuple[int, dict]:
    """Repeat ``document`` until the newly attached resolvers serve the sound field."""
    deadline = time.monotonic() + 90
    while True:
        status, body = _graphql(ctx, url, key, document)
        sound = (body.get("data") or {}).get("sound")
        if status == 200 and sound is not None:
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"resolvers never served the sound field: {status} {body!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.error with data and errorInfo nulls its field and reports one error whose data keeps
    only the selected subfields while errorInfo arrives whole; a sibling field still resolves.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-errdata-"),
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

    source = "stub_source"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    for field, code in (("faulty", FAULTY_CODE), ("sound", SOUND_CODE)):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, kind="UNIT",
            dataSourceName=source, runtime=RUNTIME, code=code,
        )
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real errdata")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    status, narrow = _first_answer(ctx, url, key, "query { faulty { id } sound { id label } }")
    assert status == 200, f"a field-level error is still HTTP 200, got {status}: {narrow!r}"
    assert narrow["data"] == {"faulty": None, "sound": {"id": "sku-9", "label": "bolt"}}, (
        f"expected faulty nulled and sound served, got data={narrow['data']!r}"
    )
    errors = narrow.get("errors") or []
    assert len(errors) == 1, f"exactly one field raised, so one error entry: {errors!r}"
    entry = errors[0]
    assert (entry.get("message"), entry.get("errorType"), entry.get("path")) == (
        "stock check failed", "StockError", ["faulty"],
    ), f"error entry message/errorType/path were {entry!r}"
    assert entry.get("data") == {"id": "sku-7"}, (
        f"error data must keep only the selected subfield id, got {entry.get('data')!r}"
    )
    assert entry.get("errorInfo") == ERROR_INFO, (
        f"errorInfo must arrive unfiltered as {ERROR_INFO!r}, got {entry.get('errorInfo')!r}"
    )

    status, wide = _graphql(ctx, url, key, "query { faulty { label note } }")
    assert status == 200, f"second query answered HTTP {status}: {wide!r}"
    assert wide.get("data") == {"faulty": None}, f"faulty must be null again: {wide.get('data')!r}"
    wide_errors = wide.get("errors") or []
    assert len(wide_errors) == 1, f"one error entry expected, got {wide_errors!r}"
    assert wide_errors[0].get("data") == {"label": "gear", "note": "internal"}, (
        f"error data must follow the new selection label+note, got {wide_errors[0].get('data')!r}"
    )
    assert wide_errors[0].get("errorInfo") == ERROR_INFO, (
        f"errorInfo must not change with the selection, got {wide_errors[0].get('errorInfo')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
