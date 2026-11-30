"""environment-variable-key-with-leading-digit-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-variable-key-with-leading-digit-rejected"
GROUP = "environment-variables"
SERVICES = ["appsync"]

_SDL = "type Query { setting(key: String!): String }"

_LOOKUP_CODE = """
export function request(ctx) {
  return { payload: ctx.env[ctx.args.key] };
}
export function response(ctx) {
  return ctx.result;
}
"""

_QUERY = "query Read($k: String!) { setting(key: $k) }"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop(undo, *gone_codes):
    """Cleanup callable that runs ``undo`` and tolerates only the resource's not-found codes."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _signed_query(ctx, url, query, variables):
    """POST a GraphQL request signed for the appsync signing name; return (status, body)."""
    env = ctx.subprocess_env()
    key_id = env.get("AWS_ACCESS_KEY_ID")
    assert key_id, "no access key is present in ctx.subprocess_env() to sign the GraphQL request"
    creds = Credentials(key_id, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    body = json.dumps({"query": query, "variables": variables}).encode()
    target = ctx.endpoint_url(url)
    signed = AWSRequest(method="POST", url=target, data=body,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    req = urllib.request.Request(target, data=body, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _read_setting(ctx, url, key, want):
    """Query ``setting(key)`` until it answers ``want``; environment changes apply asynchronously."""
    last = None
    for attempt in range(10):
        status, body = _signed_query(ctx, url, _QUERY, {"k": key})
        last = (status, body)
        assert status < 500, f"the GraphQL endpoint answered a server error: {last!r}"
        if status == 200 and not body.get("errors") and body.get("data", {}).get("setting") == want:
            return
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"setting({key!r}) never answered {want!r}; last answer was {last!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An environment-variable key that starts with a digit is refused, the stored map and the
    value a resolver reads through ctx.env stay as they were, and the legal neighbour is accepted.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envvar-"), authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    for attempt in range(20):
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] in ("SUCCESS", "FAILED"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert state["status"] == "SUCCESS", f"schema creation ended as {state!r}"

    appsync.create_data_source(apiId=api_id, name="localsource", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="setting", dataSourceName="localsource",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_LOOKUP_CODE,
    )

    original = {"GREETING_TEXT": "hello from the api", "Tier2": "standard"}
    put = appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=original)
    assert put["environmentVariables"] == original, (
        f"the put echoed {put['environmentVariables']!r}, expected {original!r}")
    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == original, f"the stored map is {stored!r}, expected {original!r}"
    url = api["uris"]["GRAPHQL"]
    _read_setting(ctx, url, "GREETING_TEXT", "hello from the api")

    bad = {**original, "9LIVES": "nine"}
    got = _refusal(lambda: appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=bad))
    rendered = ", ".join(f"{k}={v}" for k, v in bad.items())
    expected = (
        "BadRequestException",
        f"1 validation error detected: Value '{{{rendered}}}' at 'environmentVariables' failed "
        "to satisfy constraint: Map keys must satisfy constraint: [Member must have length less "
        "than or equal to 64, Member must have length greater than or equal to 2, Member must "
        "satisfy regular expression pattern: ^[A-Za-z]+\\w*$]",
    )
    assert got == expected, f"a key beginning with a digit gave {got!r}, expected {expected!r}"

    after = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert after == original, f"the refused put changed the stored map to {after!r}"
    _read_setting(ctx, url, "GREETING_TEXT", "hello from the api")

    neighbour = {**original, "LIVES9": "nine"}
    accepted = appsync.put_graphql_api_environment_variables(
        apiId=api_id, environmentVariables=neighbour)["environmentVariables"]
    assert accepted == neighbour, f"the neighbour put echoed {accepted!r}, expected {neighbour!r}"
    final = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert final == neighbour, f"after the neighbour put the stored map is {final!r}"
    _read_setting(ctx, url, "LIVES9", "nine")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
