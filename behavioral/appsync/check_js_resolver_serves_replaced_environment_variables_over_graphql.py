"""js-resolver-serves-replaced-environment-variables-over-graphql."""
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

CHECK = "js-resolver-serves-replaced-environment-variables-over-graphql"
GROUP = "environment-variables"
SERVICES = ["appsync"]

_SDL = "type Query {\n  motto: String\n  region: String\n}\n"
_CODE = (
    "export function request(ctx) {\n"
    "  return { payload: null };\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.env[ctx.info.fieldName.toUpperCase()];\n"
    "}\n"
)
_QUERY = json.dumps({"query": "query { motto region }"}).encode("utf-8")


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


def _signed_query(ctx, url: str) -> tuple[int, dict]:
    """POST the query to ``url`` signed for appsync with the run's own keys; a 4xx is a result."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    headers = {"Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=_QUERY, headers=headers)
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=_QUERY, method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _tls(ctx) -> ssl.SSLContext:
    """A TLS context that verifies as ``ctx.http_verify`` says: on, off, or against a CA bundle."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _served(ctx, url: str, want: dict, what: str) -> None:
    """Poll the endpoint until it answers ``want``: variable changes reach resolvers later."""
    deadline, last = time.monotonic() + 90, None
    while True:
        last = _signed_query(ctx, url)
        if last == (200, {"data": want}):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: the endpoint kept answering {last!r}, want 200 {want!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An APPSYNC_JS resolver reads the API's environment variables through ctx.env, and each Put
    replaces the whole set: a key left out of the next Put resolves to null over /graphql.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-envjs-"),
        authenticationType="AWS_IAM",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )

    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode("utf-8"))
    deadline = time.monotonic() + 120
    while True:
        status = appsync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "ACTIVE", "FAILED"):
            break
        assert time.monotonic() < deadline, (
            f"schema creation still {status['status']!r} after 120 s"
        )
        time.sleep(2)
    assert status["status"] in ("SUCCESS", "ACTIVE"), f"schema creation ended {status!r}"

    appsync.create_data_source(apiId=api_id, name="local", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="local"), "NotFoundException"
        )
    )
    for field in ("motto", "region"):
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName="local",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=_CODE,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(
                    apiId=api_id, typeName="Query", fieldName=f
                ),
                "NotFoundException",
            )
        )

    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    first = {"MOTTO": ctx.unique_name("steady-"), "REGION": ctx.region}
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables=first)
    _served(ctx, url, {"motto": first["MOTTO"], "region": ctx.region}, "after the first Put")

    second = {"MOTTO": ctx.unique_name("revised-")}
    appsync.put_graphql_api_environment_variables(apiId=api_id, environmentVariables=second)
    stored = appsync.get_graphql_api_environment_variables(apiId=api_id)["environmentVariables"]
    assert stored == second, f"the second Put left {stored!r} stored, want exactly {second!r}"
    _served(ctx, url, {"motto": second["MOTTO"], "region": None}, "after the replacing Put")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
