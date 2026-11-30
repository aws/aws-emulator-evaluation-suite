"""graphql-aws-iam-directive-field-answers-signed-caller-under-api-key-default."""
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

CHECK = "graphql-aws-iam-directive-field-answers-signed-caller-under-api-key-default"
GROUP = "field-authorization"
SERVICES = ["appsync"]

# No directive on `ledger`: it inherits the API's default mode (API_KEY) and nothing else.
SCHEMA = """
type Query {
  vault: String @aws_iam
  ledger: String
}
schema { query: Query }
"""

QUERY = "query Pair { vault ledger }"
FIELD_VALUES = {"vault": "vault-signed-answer", "ledger": "ledger-key-answer"}


def _drop(svc, api_id):
    def undo():
        try:
            svc.delete_graphql_api(apiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _wait_for(read, done, what, budget_s=150.0):
    """Re-run ``read`` until ``done(result)``; raise naming ``what`` and the last result."""
    stop = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last={result!r}")
        time.sleep(2.0)


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _send(ctx, url, body, headers):
    """POST raw bytes; ``(status, json)`` or ``(None, reason)`` while the host is not answering."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        text = exc.read()
        try:
            return exc.code, json.loads(text or b"{}")
        except ValueError:
            return exc.code, {"unparsed": text.decode(errors="replace")}
    except (urllib.error.URLError, OSError) as exc:
        return None, str(exc)


def _with_key(ctx, url, key):
    body = json.dumps({"query": QUERY}).encode()
    return _send(ctx, url, body, {"Content-Type": "application/json", "x-api-key": key})


def _with_sigv4(ctx, url):
    """The same query signed for ``appsync`` with the run's own keys."""
    body = json.dumps({"query": QUERY}).encode()
    env = ctx.subprocess_env()
    if not env.get("AWS_ACCESS_KEY_ID"):
        raise AssertionError("the run exposes no signing keys, so the AWS_IAM caller cannot sign")
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    signed = AWSRequest(method="POST", url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    return _send(ctx, url, body, dict(signed.headers))


def _answered(result):
    status, doc = result
    return status == 200 and isinstance(doc, dict) and isinstance(doc.get("data"), dict)


def _grade(status, doc, allowed, refused, caller):
    assert status == 200, f"{caller}: expected HTTP 200 with partial data, got {status} {doc!r}"
    data = doc["data"]
    assert data.get(allowed) == FIELD_VALUES[allowed], (
        f"{caller}: expected {allowed}={FIELD_VALUES[allowed]!r}, got data={data!r}"
    )
    assert refused in data and data[refused] is None, (
        f"{caller}: expected {refused} present and null, got data={data!r}"
    )
    errors = doc.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, (
        f"{caller}: expected one authorization error, got {errors!r}"
    )
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", f"Not Authorized to access {refused} on type Query", [refused])
    assert got == want, f"{caller}: expected error {want!r}, got {got!r}"


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With API_KEY as default and AWS_IAM added, an @aws_iam field answers a SigV4 caller while an
    undirected field stays API_KEY-only, so each caller gets its own field and Unauthorized for the
    other's.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    svc = ctx.client("appsync")
    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-iamdir-"),
        authenticationType="API_KEY",
        additionalAuthenticationProviders=[{"authenticationType": "AWS_IAM"}],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_drop(svc, api_id))

    svc.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(
        lambda: svc.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "ACTIVE", "FAILED"),
        "schema creation to finish",
    )
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    source = svc.create_data_source(apiId=api_id, name="echo", type="NONE")["dataSource"]["name"]
    for field, value in FIELD_VALUES.items():
        svc.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=source,
            requestMappingTemplate=json.dumps({"version": "2018-05-29", "payload": value}),
            responseMappingTemplate="$util.toJson($context.result)",
        )
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, doc = _wait_for(lambda: _with_sigv4(ctx, url), _answered, "a SigV4 caller to be answered")
    _grade(status, doc, "vault", "ledger", "SigV4 caller")

    status, doc = _wait_for(lambda: _with_key(ctx, url, key), _answered, "an API-key caller to be answered")
    _grade(status, doc, "ledger", "vault", "API-key caller")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
