"""js-util-matches-malformed-pattern-returns-undefined."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "js-util-matches-malformed-pattern-returns-undefined"
GROUP = "js-runtime-utilities"
SERVICES = ["appsync"]

_SCHEMA = "type Query { wellFormed: String, malformed: String }\nschema { query: Query }\n"


def _matcher_js(pattern: str) -> str:
    """A resolver whose field reports the type and value util.matches(pattern, "abc") returns."""
    return (
        "import { util } from '@aws-appsync/utils';\n\n"
        "export function request(ctx) {\n  return { payload: null };\n}\n\n"
        "export function response(ctx) {\n"
        f"  const verdict = util.matches({json.dumps(pattern)}, 'abc');\n"
        # A template literal renders an undefined value as the empty string in this runtime.
        "  return `${typeof verdict}:${verdict}`;\n"
        "}\n"
    )


_QUERY = json.dumps({"query": "query { wellFormed malformed }"}).encode("utf-8")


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
    """util.matches with a malformed pattern returns undefined instead of a boolean and raises no
    GraphQL error, while a well-formed pattern in a sibling field returns its boolean.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-behav-badregex-"), authenticationType="API_KEY",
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
    for field, pattern in (("wellFormed", "a.c"), ("malformed", "a[c")):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="local",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_matcher_js(pattern),
        )
        ctx.on_cleanup(_teardown(
            lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
            "NotFoundException",
        ))
    target = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The well-formed sibling is the control: wait until the new API serves its resolvers.
    deadline = time.monotonic() + min(120.0, ctx.time_left() / 3)
    while True:
        status, body = _ask(ctx, target, key)
        data = body.get("data") if status == 200 else None
        if isinstance(data, dict) and data.get("wellFormed") == "boolean:true":
            break
        assert time.monotonic() < deadline, (
            f"the query answered {status} {json.dumps(body)[:400]}"
        )
        time.sleep(2)
    assert body == {"data": {"wellFormed": "boolean:true", "malformed": "undefined:"}}, (
        f"the query answered {json.dumps(body)[:400]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
