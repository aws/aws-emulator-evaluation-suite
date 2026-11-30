"""js-util-auto-id-mints-distinct-uuids-per-query."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-auto-id-mints-distinct-uuids-per-query"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query }
type Query {
  mint(count: Int!): [String]
}
"""
RUNTIME = {"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}
MINT_CODE = """import { util } from '@aws-appsync/utils';
export function request(ctx) {
  return { payload: ctx.args.count };
}
export function response(ctx) {
  const slots = [0, 1, 2, 3, 4, 5, 6, 7].slice(0, ctx.result);
  return slots.map(() => util.autoId());
}
"""
CANONICAL = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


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


def _minted(ctx, url: str, key: str, count: int) -> list:
    """The ids ``mint(count)`` returns, repeating until the new resolver answers."""
    deadline = time.monotonic() + 90
    while True:
        status, body = _graphql(ctx, url, key, f"query {{ mint(count: {count}) }}")
        ids = (body.get("data") or {}).get("mint")
        if status == 200 and ids is not None and not body.get("errors"):
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"mint({count}) never answered cleanly: {status} {body!r}")
        time.sleep(2)


def _uuid_shape(value) -> bool:
    """Canonical lowercase RFC 4122 random UUID: version nibble 4, variant 8, 9, a or b."""
    return (
        isinstance(value, str) and bool(CANONICAL.match(value))
        and value[14] == "4" and value[19] in "89ab"
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.autoId mints a fresh random UUID per call: a query asking for five returns five distinct
    canonical v4 UUIDs, a repeat query shares none of them, and asking for zero returns an empty list.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/built-in-util-js.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-autoid-"),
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

    source = "local_ids"
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="mint", kind="UNIT",
        dataSourceName=source, runtime=RUNTIME, code=MINT_CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="mint"),
        "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real autoid")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException"))

    first = _minted(ctx, url, key, 5)
    assert len(first) == 5, f"mint(count: 5) must return five ids, got {len(first)}: {first!r}"
    malformed = [v for v in first if not _uuid_shape(v)]
    assert not malformed, f"ids not canonical v4 UUIDs: {malformed!r}"
    assert len(set(first)) == 5, f"each util.autoId call must differ, got {first!r}"

    second = _minted(ctx, url, key, 5)
    assert len(second) == 5 and all(_uuid_shape(v) for v in second), (
        f"repeat query must return five v4 UUIDs, got {second!r}"
    )
    shared = set(first) & set(second)
    assert not shared, f"a repeat query must mint new ids, but reused {sorted(shared)!r}"

    empty = _minted(ctx, url, key, 0)
    assert empty == [], f"mint(count: 0) must return an empty list, got {empty!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
