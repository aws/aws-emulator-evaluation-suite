"""graphql-util-auth-type-names-each-caller-mode."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-util-auth-type-names-each-caller-mode"
GROUP = "graphql-authorization"
SERVICES = ["appsync"]

_SCHEMA = "type Query { mode: String @aws_api_key @aws_iam }\nschema { query: Query }\n"
_MODE_JS = (
    "import { util } from '@aws-appsync/utils';\n\n"
    "export function request(ctx) {\n  return { payload: null };\n}\n\n"
    "export function response(ctx) {\n  return util.authType();\n}\n"
)
_QUERY = json.dumps({"query": "query { mode }"}).encode("utf-8")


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


def _send(ctx, target: str, headers: dict) -> tuple[int, dict]:
    req = urllib.request.Request(target, data=_QUERY, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, {"unparsed": raw.decode("utf-8", "replace")[:300]}


def _with_key(ctx, target: str, key: str) -> tuple[int, dict]:
    return _send(ctx, target, {"Content-Type": "application/json", "x-api-key": key})


def _with_sigv4(ctx, target: str) -> tuple[int, dict]:
    """The same query signed for the appsync service with the caller's own credentials."""
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "no caller credentials are available to sign the query"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="POST", url=target, data=_QUERY,
                        headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    return _send(ctx, target, dict(signed.headers))


def _wait_schema(appsync, api_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        state = appsync.get_schema_creation_status(apiId=api_id)
        if state["status"] == "SUCCESS":
            return
        assert state["status"] != "FAILED", f"schema creation failed: {state.get('details')!r}"
        assert time.monotonic() < deadline, f"schema still {state['status']!r} after {budget_s}s"
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "cap:c7", "concern:data-plane", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """On an API with an API key default and IAM as an additional mode, util.authType() in a
    resolver names the mode that authorized each request: the key or the SigV4 signature.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-behav-authtype-"), authenticationType="API_KEY",
        additionalAuthenticationProviders=[{"authenticationType": "AWS_IAM"}],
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
    appsync.create_data_source(apiId=api_id, name="blank", type="NONE")
    ctx.on_cleanup(_teardown(lambda: appsync.delete_data_source(apiId=api_id, name="blank"),
                             "NotFoundException"))
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="mode", dataSourceName="blank",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_MODE_JS,
    )
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName="mode"),
        "NotFoundException",
    ))
    target = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    keyed = {"data": {"mode": "API Key Authorization"}}
    deadline = time.monotonic() + min(120.0, ctx.time_left() / 3)
    while True:
        status, body = _with_key(ctx, target, key)
        if (status, body) == (200, keyed):
            break
        assert time.monotonic() < deadline, (
            f"the API-key request answered {status} {json.dumps(body)[:300]}"
        )
        time.sleep(2)

    status, body = _with_sigv4(ctx, target)
    assert (status, body) == (200, {"data": {"mode": "IAM Authorization"}}), (
        f"the SigV4-signed request answered {status} {json.dumps(body)[:300]}"
    )

    status, body = _with_key(ctx, target, key)
    assert (status, body) == (200, keyed), (
        f"after the signed request the API-key request answered {status} "
        f"{json.dumps(body)[:300]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
