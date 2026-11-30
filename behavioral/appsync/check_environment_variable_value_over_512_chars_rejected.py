"""environment-variable-value-over-512-chars-rejected."""
from __future__ import annotations

import json
import string
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-variable-value-over-512-chars-rejected"
GROUP = "environment-variables"
SERVICES = ["appsync"]

_SCHEMA = "type Query { reveal: String }\nschema { query: Query }\n"
_CODE = """
export function request(ctx) {
  return { payload: null };
}
export function response(ctx) {
  return JSON.stringify({ wide: ctx.env.WIDE_VALUE, blank: ctx.env.BLANK_VALUE });
}
"""
_QUERY = json.dumps({"query": "query { reveal }"}).encode("utf-8")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _text(length):
    """A deterministic, non-repeating-looking string of exactly ``length`` characters."""
    pool = string.ascii_letters + string.digits
    return "".join(pool[(i * 7) % len(pool)] for i in range(length))


def _signed_query(ctx, url):
    """POST the query to the published GraphQL URL, SigV4-signed with the check's own keys."""
    env = ctx.subprocess_env()
    key_id = env.get("AWS_ACCESS_KEY_ID")
    assert key_id, "no signing keys are exposed to the check, so the IAM-authorized query cannot run"
    creds = Credentials(key_id, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    target = ctx.endpoint_url(url)
    signed = AWSRequest(method="POST", url=target, data=_QUERY,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    req = urllib.request.Request(target, data=_QUERY, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {"http_error_body": exc.read().decode("utf-8", "replace")[:300]}


def _served_until(ctx, url, want, *, budget_s=60.0):
    """Poll the resolver until it serves ``want``; raise quoting the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _signed_query(ctx, url)
        raw = (body.get("data") or {}).get("reveal") if status == 200 else None
        served = json.loads(raw) if isinstance(raw, str) else None
        if served == want:
            return served
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the resolver served status {status} with lengths "
                f"{ {k: len(v or '') for k, v in (served or {}).items()}!r}, "
                f"expected {len(want['wide'])} and {len(want['blank'])} chars; "
                f"errors={str(body.get('errors') or body)[:200]}"
            )
        time.sleep(3)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An environment variable value may hold 0 to 512 characters: a 513-character value is
    refused and the 512-character and empty values already stored keep being served to resolvers.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envlen-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_graphql_api(apiId=api_id),
                             "NotFoundException"))
    url = api["uris"]["GRAPHQL"]

    appsync.start_schema_creation(apiId=api_id, definition=_SCHEMA.encode("utf-8"))
    deadline = time.monotonic() + 120
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "ACTIVE"):
            break
        assert state["status"] != "FAILED", f"schema creation failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} after 120 s"
        time.sleep(2)

    appsync.create_data_source(apiId=api_id, name="nothing", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="reveal", dataSourceName="nothing",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_CODE,
    )

    stored = {"WIDE_VALUE": _text(512), "BLANK_VALUE": ""}
    put = appsync.put_graphql_api_environment_variables(apiId=api_id,
                                                         environmentVariables=stored)
    assert put["environmentVariables"] == stored, "the 512-char and empty values were not echoed"
    expected = {"wide": stored["WIDE_VALUE"], "blank": ""}
    _served_until(ctx, url, expected)

    # One key only, so the refusal's echo of the map has a single possible rendering.
    too_wide = _text(513)
    try:
        accepted = appsync.put_graphql_api_environment_variables(
            apiId=api_id, environmentVariables={"WIDE_VALUE": too_wide}
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(
            f"a 513-char value was accepted; stored lengths "
            f"{ {k: len(v) for k, v in accepted['environmentVariables'].items()}!r}"
        )
    assert got == (
        "BadRequestException",
        f"1 validation error detected: Value '{{WIDE_VALUE={too_wide}}}' at 'environmentVariables'"
        " failed to satisfy constraint: Map value must satisfy constraint: [Member must have"
        " length less than or equal to 512, Member must have length greater than or equal to 0]",
    ), f"a 513-char value drew {got!r}"

    kept = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert kept == stored, (
        f"after the refusal the stored lengths are "
        f"{ {k: len(v) for k, v in kept.items()}!r}, expected 512 and 0"
    )
    _served_until(ctx, url, expected)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
