"""js-auto-ksuid-base62-carries-request-second."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-auto-ksuid-base62-carries-request-second"
GROUP = "js-id-utilities"
SERVICES = ["appsync"]

_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_KSUID_EPOCH = 1_400_000_000
_SDL = """
type KsuidPair {
  first: String
  second: String
  epochSeconds: String
}

type Query {
  ksuidPair: KsuidPair
}
"""
_CODE = """
export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  return {
    first: util.autoKsuid(),
    second: util.autoKsuid(),
    epochSeconds: `${util.time.nowEpochSeconds()}`,
  };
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


def _await_schema(appsync, api_id: str) -> None:
    """Submit the schema and wait for its creation to finish."""
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"):
            break
        assert time.monotonic() < deadline, f"schema creation still {state['status']!r} after 120 s"
        time.sleep(2)
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"


def _post(ctx, url: str, key: str) -> tuple[int, dict]:
    """Send the pair query; only a 401 from a key that is not live yet is retried."""
    status, body = 0, {}
    for attempt in range(8):
        resp = requests.post(
            url, json={"query": "query Pair { ksuidPair { first second epochSeconds } }"},
            headers={"Content-Type": "application/json", "x-api-key": key},
            verify=ctx.http_verify, timeout=30,
        )
        status, body = resp.status_code, resp.json()
        if status != 401:
            break
        time.sleep(min(2 ** attempt, 8))
    return status, body


def _decode(ksuid: str) -> bytes:
    """The 20 bytes a 27-character base62 KSUID encodes."""
    value = 0
    for ch in ksuid:
        value = value * 62 + _BASE62.index(ch)
    return value.to_bytes(20, "big")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """util.autoKsuid returns 27-character base62 KSUIDs whose 4-byte prefix, counted from the KSUID
    epoch, is within 5 s of the resolver's own clock, and two calls in one request differ in payload.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-ksuid-")[:60], authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    _await_schema(appsync, api_id)
    source = ctx.unique_name("sim2real_ksuid_none_").replace("-", "_")
    appsync.create_data_source(apiId=api_id, name=source, type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ksuidPair", dataSourceName=source,
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="ksuidPair"),
        "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    status, body = _post(ctx, ctx.endpoint_url(api["uris"]["GRAPHQL"]), key)
    assert status == 200 and "errors" not in body, f"the query answered {status} {body!r}"
    pair = body["data"]["ksuidPair"]
    ids = [pair["first"], pair["second"]]
    shaped = [k for k in ids if isinstance(k, str) and len(k) == 27
              and all(ch in _BASE62 for ch in k) and k <= "aWgEPTl1tmebfsQzFP4bxwgy80V"]
    assert shaped == ids, f"values outside the 27-character base62 KSUID form: {ids!r}"
    assert ids[0] != ids[1], f"two util.autoKsuid calls in one request returned {ids!r}"

    now = int(pair["epochSeconds"])
    decoded = [_decode(k) for k in ids]
    seconds = [int.from_bytes(raw[:4], "big") + _KSUID_EPOCH for raw in decoded]
    assert all(abs(s - now) <= 5 for s in seconds), (
        f"KSUID timestamps {seconds!r} are not within 5 s of the resolver's second {now}"
    )
    assert decoded[0][4:] != decoded[1][4:], f"the two KSUID payloads repeat: {ids!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
