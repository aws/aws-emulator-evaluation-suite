"""js-util-time-converts-epoch-and-parses-iso-in-graphql-response."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-time-converts-epoch-and-parses-iso-in-graphql-response"
GROUP = "resolver-runtime"
SERVICES = ["appsync"]

_SDL = """
type Clock {
  iso: String
  utcText: String
  kolkataText: String
  seconds: Float
  fromIso: Float
  fromPattern: Float
}
type Query {
  clock(stamp: String!, local: String!): Clock
}
schema { query: Query }
"""

# util.time runs inside the resolver; the NONE data source only echoes the payload back.
_CODE = """
import { util } from '@aws-appsync/utils';

export function request(ctx) {
  const ms = util.time.parseISO8601ToEpochMilliSeconds(ctx.args.stamp);
  return {
    payload: {
      iso: util.time.epochMilliSecondsToISO8601(ms),
      utcText: util.time.epochMilliSecondsToFormatted(ms, 'yyyy-MM-dd HH:mm:ss'),
      kolkataText: util.time.epochMilliSecondsToFormatted(ms, 'yyyy-MM-dd HH:mm Z', 'Asia/Kolkata'),
      seconds: util.time.epochMilliSecondsToSeconds(ms),
      fromIso: ms,
      fromPattern: util.time.parseFormattedToEpochMilliSeconds(ctx.args.local, 'dd/MM/yyyy HH:mm', 'Asia/Tokyo'),
    },
  };
}

export function response(ctx) {
  return ctx.result;
}
"""


def _ignore_missing(undo):
    """A teardown that treats NotFoundException as already gone and raises anything else."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _ssl_context(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, url, key, query, variables):
    """POST one GraphQL request with the API key; returns (status, decoded body)."""
    body = json.dumps({"query": query, "variables": variables}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx)) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        return exc.code, json.loads(raw) if raw.strip().startswith("{") else raw


def _ask_once_key_works(ctx, url, key, query, variables):
    """Retry only while a freshly minted API key is still being refused with 401."""
    delay = 1.0
    for _ in range(10):
        status, body = _ask(ctx, url, key, query, variables)
        if status != 401:
            return status, body
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the API key was still refused after 10 attempts: {body!r}")


def _schema_ready(appsync, api_id):
    deadline = time.monotonic() + 120
    while True:
        got = appsync.get_schema_creation_status(apiId=api_id)
        if got["status"] in ("SUCCESS", "ACTIVE"):
            return
        if got["status"] == "FAILED":
            raise AssertionError(f"schema creation failed: {got.get('details')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"schema still {got['status']!r} after 120 s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.time in an APPSYNC_JS resolver converts epoch millis to ISO, UTC and zoned text and
    parses ISO and patterned local times back to the same instant, as the GraphQL response shows.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/time-helpers-in-util-time-js.html
    """
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-jstime-")

    api = appsync.create_graphql_api(
        name=name, authenticationType="API_KEY", tags={"sim2real": CHECK}
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_graphql_api(apiId=api_id)))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api_key(apiId=api_id, id=key_id)))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    _schema_ready(appsync, api_id)

    appsync.create_data_source(apiId=api_id, name="echo", type="NONE")
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_data_source(apiId=api_id, name="echo")))

    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="clock", dataSourceName="echo",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )
    ctx.on_cleanup(_ignore_missing(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="clock")
    ))

    # The instant comes from the live clock; a fixed 123 ms fraction exposes the millis.
    whole = int(time.time()) - 86400
    ms = whole * 1000 + 123
    instant = datetime.fromtimestamp(whole, tz=timezone.utc)
    stamp_at = instant.astimezone(timezone(timedelta(hours=-3)))
    stamp = stamp_at.strftime("%Y-%m-%dT%H:%M:%S.123-03:00")
    tokyo = instant.astimezone(timezone(timedelta(hours=9)))
    local = tokyo.strftime("%d/%m/%Y %H:%M")
    minute_ms = (whole - whole % 60) * 1000

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    query = (
        "query Q($stamp: String!, $local: String!) {"
        " clock(stamp: $stamp, local: $local)"
        " { iso utcText kolkataText seconds fromIso fromPattern } }"
    )
    status, body = _ask_once_key_works(
        ctx, url, key_id, query,
        {"stamp": stamp, "local": local},
    )
    assert status == 200, f"GraphQL POST answered {status}: {body!r}"
    assert "errors" not in body, f"the resolver raised GraphQL errors: {body['errors']!r}"
    got = body["data"]["clock"]

    want_iso = instant.strftime("%Y-%m-%dT%H:%M:%S") + ".123Z"
    assert got["iso"] == want_iso, (
        f"epochMilliSecondsToISO8601 gave {got['iso']!r}, want {want_iso!r}; response {got!r}"
    )
    want_utc = instant.strftime("%Y-%m-%d %H:%M:%S")
    assert got["utcText"] == want_utc, (
        f"epochMilliSecondsToFormatted in UTC gave {got['utcText']!r}, want {want_utc!r}"
    )
    kolkata = instant.astimezone(timezone(timedelta(hours=5, minutes=30)))
    want_kolkata = kolkata.strftime("%Y-%m-%d %H:%M") + " +0530"
    assert got["kolkataText"] == want_kolkata, (
        f"epochMilliSecondsToFormatted in Asia/Kolkata gave {got['kolkataText']!r}, "
        f"want {want_kolkata!r}"
    )
    assert got["seconds"] == whole, (
        f"epochMilliSecondsToSeconds({ms}) gave {got['seconds']!r}, want {whole}"
    )
    assert got["fromIso"] == ms, (
        f"parseISO8601ToEpochMilliSeconds({stamp!r}) gave {got['fromIso']!r}, want {ms}"
    )
    assert got["fromPattern"] == minute_ms, (
        f"parseFormattedToEpochMilliSeconds({local!r}, Asia/Tokyo) gave {got['fromPattern']!r}, "
        f"want {minute_ms}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
