"""js-util-matches-requires-whole-string-match."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-matches-requires-whole-string-match"
GROUP = "js-runtime-utilities"
SERVICES = ["appsync"]

_SCHEMA = "type Query { verdicts: String }\nschema { query: Query }\n"
# Each pair is (pattern, subject); the resolver returns util.matches over every pair, in order.
_PAIRS = [
    ["a.c", "abc"],
    ["b", "abc"],
    ["[0-9]+", "2048"],
    ["[0-9]+", "20x48"],
    ["Ab", "ab"],
    ["(?i)Ab", "ab"],
]
_MATCH_JS = (
    "import { util } from '@aws-appsync/utils';\n\n"
    "export function request(ctx) {\n  return { payload: null };\n}\n\n"
    "export function response(ctx) {\n"
    f"  const pairs = {json.dumps(_PAIRS)};\n"
    "  return JSON.stringify(pairs.map((p) => util.matches(p[0], p[1])));\n"
    "}\n"
)
_QUERY = json.dumps({"query": "query { verdicts }"}).encode("utf-8")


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


def _tls(ctx) -> ssl.SSLContext:
    """An SSL context honouring ``ctx.http_verify`` (a bool or a trust bundle path)."""
    verify = ctx.http_verify
    if verify is False:
        loose = ssl.create_default_context()
        loose.check_hostname = False
        loose.verify_mode = ssl.CERT_NONE
        return loose
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _ask(ctx, target: str, key: str) -> tuple[int, dict]:
    req = urllib.request.Request(target, data=_QUERY, method="POST",
                                 headers={"Content-Type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"unparsed": raw.decode("utf-8", "replace")[:300]}


def _wait_schema(appsync, api_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema creation failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """util.matches in a JavaScript resolver follows Java Pattern semantics: the pattern must
    match the whole subject, not a substring, and it is case-sensitive unless the pattern says not.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-behav-matches-"), authenticationType="API_KEY",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                             "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    _wait_schema(appsync, api_id, min(120.0, ctx.time_left() / 3))
    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="local"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="verdicts", dataSourceName="local",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_MATCH_JS,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="verdicts"),
        "NotFoundException",
    ))
    target = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    deadline = time.monotonic() + min(120.0, ctx.time_left() / 3)
    while True:
        status, body = _ask(ctx, target, key)
        raw = (body.get("data") or {}).get("verdicts") if status == 200 else None
        if isinstance(raw, str):
            break
        assert time.monotonic() < deadline, (
            f"the resolver answered {status} {json.dumps(body)[:300]}"
        )
        time.sleep(2)
    assert "errors" not in body, f"the resolver also reported {body['errors']!r}"
    verdicts = json.loads(raw)
    expected = [True, False, True, False, False, True]
    assert verdicts == expected, (
        f"util.matches over {_PAIRS!r} gave {verdicts!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
