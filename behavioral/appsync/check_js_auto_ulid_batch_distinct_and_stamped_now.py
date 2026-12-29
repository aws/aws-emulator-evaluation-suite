"""js-auto-ulid-batch-distinct-and-stamped-now."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-auto-ulid-batch-distinct-and-stamped-now"
GROUP = "js-id-utilities"
SERVICES = ["appsync"]

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_SDL = """
type UlidBatch {
  ulids: [String]
  stampedAt: String
}

type Query {
  ulidBatch: UlidBatch
}
"""
_CODE = """
export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  const ulids = [];
  for (const slot of [1, 2, 3, 4, 5]) {
    ulids.push(util.autoUlid());
  }
  return { ulids: ulids, stampedAt: `${util.time.nowEpochMilliSeconds()}` };
}
"""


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


def _schema_ready(appsync, api_id: str) -> None:
    """Start the schema and poll its creation to a terminal status."""
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema creation still {state['status']!r} after 120 s"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"


def _query(ctx, url: str, key: str) -> tuple[int, dict]:
    """POST the batch query; a fresh key may answer 401 for a few seconds, so retry that alone."""
    status, body = 0, {}
    for attempt in range(8):
        resp = requests.post(
            url, json={"query": "{ ulidBatch { ulids stampedAt } }"},
            headers={"Content-Type": "application/json", "x-api-key": key},
            verify=ctx.http_verify, timeout=30,
        )
        status, body = resp.status_code, resp.json()
        if status != 401:
            break
        time.sleep(min(2 ** attempt, 8))
    return status, body


def _ulid_millis(ulid: str) -> int:
    """The 48-bit millisecond timestamp the first ten characters encode."""
    value = 0
    for ch in ulid[:10]:
        value = value * 32 + _CROCKFORD.index(ch)
    return value


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """util.autoUlid in an APPSYNC_JS resolver returns 26-character Crockford ULIDs, distinct within
    one request, whose millisecond timestamp is within 5 s of the resolver's own clock.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-ulid-")[:60], authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _schema_ready(appsync, api_id)
    source = ctx.unique_name("sim2real_ulid_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ulidBatch", dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="ulidBatch"),
        "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    status, body = _query(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key)
    assert status == 200 and "errors" not in body, f"the query answered {status} {body!r}"
    batch = body["data"]["ulidBatch"]
    ulids = batch["ulids"]
    assert isinstance(ulids, list) and len(ulids) == 5, f"expected five ULIDs, got {ulids!r}"
    shaped = [u for u in ulids if isinstance(u, str) and len(u) == 26
              and all(ch in _CROCKFORD for ch in u) and u[0] in "01234567"]
    assert shaped == ulids, f"values outside the 26-character Crockford ULID form: {ulids!r}"
    assert len(set(ulids)) == 5, f"util.autoUlid repeated a value within one request: {ulids!r}"

    stamped = int(batch["stampedAt"])
    offsets = [_ulid_millis(u) - stamped for u in ulids]
    assert all(abs(off) <= 5_000 for off in offsets), (
        f"ULID timestamps differ from the resolver's {stamped} ms by {offsets!r} ms, beyond 5 s"
    )
    random_parts = {u[10:] for u in ulids}
    assert len(random_parts) == 5, f"the random parts of the ULIDs repeat: {ulids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
