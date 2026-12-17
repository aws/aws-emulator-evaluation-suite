"""directive-naming-absent-mode-refuses-every-caller."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directive-naming-absent-mode-refuses-every-caller"
GROUP = "auth-directives"
SERVICES = ["appsync"]

# The API has API_KEY and AWS_IAM; `relay` names only AWS_LAMBDA, which it does not have.
SDL = """schema { query: Query }
type Query {
  relay: String @aws_lambda
  signed: String @aws_iam
  lobby: String
}
"""


def _undo(call, *missing):
    """Cleanup that runs ``call`` and tolerates only the resource's own not-found codes."""
    def go():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return go


def _until(fetch, ok, label, limit_s=150.0):
    """Call ``fetch`` until ``ok`` accepts its answer; raise with the last answer at the limit."""
    end = time.monotonic() + limit_s
    while True:
        got = fetch()
        if ok(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{label}: gave up after {limit_s:.0f}s, last answer {got!r}")
        time.sleep(2.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_headers(ctx, url, body):
    """SigV4 headers for an appsync POST of ``body``, signed with the run's own credentials."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    request = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(request)
    return dict(request.headers.items())


def _graphql(ctx, url, document, headers=None):
    """POST ``document``, signed when no ``headers`` are given; ``(status, body)``."""
    body = json.dumps({"query": document}).encode()
    sent = headers if headers is not None else _signed_headers(ctx, url, body)
    request = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json", **sent},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        payload = exc.read()
        try:
            return exc.code, json.loads(payload or b"{}")
        except ValueError:
            return exc.code, {"raw": payload.decode(errors="replace")}
    except OSError as exc:
        return None, repr(exc)


def _resolved(answer):
    status, body = answer
    return status == 200 and isinstance(body, dict) and isinstance(body.get("data"), dict)


def _denials(body):
    return [(e.get("errorType"), e.get("message"), e.get("path")) for e in body.get("errors") or []]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A field marked only with a mode the API lacks (@aws_lambda on an API_KEY plus AWS_IAM API) is
    null with one Unauthorized error for an API key and for SigV4, who each read their own field.
    """
    appsync = ctx.client("appsync")

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-absentdir-"),
        authenticationType="API_KEY",
        additionalAuthenticationProviders=[{"authenticationType": "AWS_IAM"}],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{26}", api_id or ""), f"the API id {api_id!r} is not 26 lowercase alphanumerics"

    appsync.start_schema_creation(apiId=api_id, definition=SDL.encode())
    built = _until(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "FAILED"), "schema build",
    )
    assert built["status"] == "SUCCESS", f"the schema did not build: {built!r}"

    appsync.create_data_source(apiId=api_id, name="fixed", type="NONE")
    for field in ("relay", "signed", "lobby"):
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="fixed",
            requestMappingTemplate=json.dumps({"version": "2018-05-29", "payload": f"{field}-value"}),
            responseMappingTemplate="$util.toJson($ctx.result)",
        )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    assert re.fullmatch(r"da2-[a-z0-9]{26}", key or ""), (
        f"the API key id {key!r} is not da2- and 26 lowercase alphanumerics"
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    relay_denied = ("Unauthorized", "Not Authorized to access relay on type Query", ["relay"])

    status, body = _until(
        lambda: _graphql(ctx, url, "query { relay lobby }", {"x-api-key": key}), _resolved, "the API-key caller",
    )
    assert status == 200, f"the API-key caller got HTTP {status}: {body!r}"
    assert body["data"] == {"relay": None, "lobby": "lobby-value"}, (
        f"the API key read {body['data']!r}; expected only relay nulled"
    )
    assert _denials(body) == [relay_denied], f"the API-key caller's errors were {body.get('errors')!r}"

    status, body = _until(lambda: _graphql(ctx, url, "query { relay signed }"), _resolved, "the SigV4 caller")
    assert status == 200, f"the SigV4 caller got HTTP {status}: {body!r}"
    assert body["data"] == {"relay": None, "signed": "signed-value"}, (
        f"the SigV4 caller read {body['data']!r}; expected only relay nulled"
    )
    assert _denials(body) == [relay_denied], f"the SigV4 caller's errors were {body.get('errors')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
