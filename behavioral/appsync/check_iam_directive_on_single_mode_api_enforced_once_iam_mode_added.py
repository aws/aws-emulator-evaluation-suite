"""iam-directive-on-single-mode-api-enforced-once-iam-mode-added."""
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

CHECK = "iam-directive-on-single-mode-api-enforced-once-iam-mode-added"
GROUP = "auth-directives"
SERVICES = ["appsync"]

# One schema throughout: `vault` names AWS_IAM, `lobby` names no mode.
SDL = """schema { query: Query }
type Query {
  vault: String @aws_iam
  lobby: String
}
"""

DOCUMENT = "query { vault lobby }"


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On an API with API_KEY as its only mode an @aws_iam field answers an API key; once AWS_IAM is
    added as a mode, the same field refuses the key with one Unauthorized error and answers SigV4.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")

    name = ctx.unique_name("sim2real-solodir-")
    api = appsync.create_graphql_api(name=name, authenticationType="API_KEY", tags={"sim2real": CHECK})["graphqlApi"]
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
    for field in ("vault", "lobby"):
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

    status, body = _until(lambda: _graphql(ctx, url, DOCUMENT, {"x-api-key": key}), _resolved, "the API-key caller")
    assert (status, body) == (200, {"data": {"vault": "vault-value", "lobby": "lobby-value"}}), (
        f"with API_KEY as the only mode, the key read HTTP {status} {body!r}"
    )

    updated = appsync.update_graphql_api(
        apiId=api_id, name=name, authenticationType="API_KEY",
        additionalAuthenticationProviders=[{"authenticationType": "AWS_IAM"}],
    )["graphqlApi"]
    modes = [p["authenticationType"] for p in updated.get("additionalAuthenticationProviders") or []]
    assert modes == ["AWS_IAM"], f"the update stored additional modes {modes!r}"

    # The new mode reaches the endpoint asynchronously; wait until the key is refused somewhere.
    status, body = _until(
        lambda: _graphql(ctx, url, DOCUMENT, {"x-api-key": key}),
        lambda a: _resolved(a) and bool(a[1].get("errors")), "the key to meet the @aws_iam field",
    )
    assert body["data"] == {"vault": None, "lobby": "lobby-value"}, (
        f"after AWS_IAM was added the key read {body['data']!r}; expected only vault nulled"
    )
    assert _denials(body) == [("Unauthorized", "Not Authorized to access vault on type Query", ["vault"])], (
        f"after AWS_IAM was added the key's errors were {body.get('errors')!r}"
    )

    status, body = _until(lambda: _graphql(ctx, url, "query { vault }"), _resolved, "the SigV4 caller")
    assert (status, body) == (200, {"data": {"vault": "vault-value"}}), (
        f"the SigV4 caller read the @aws_iam field as HTTP {status} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
