"""aws-iam-field-directive-narrows-dual-mode-type-to-sigv4-caller."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-iam-field-directive-narrows-dual-mode-type-to-sigv4-caller"
GROUP = "auth-directives"
SERVICES = ["appsync"]

# Memo admits both modes at type level; its `sealed` field narrows itself to AWS_IAM alone.
SCHEMA = """schema { query: Query }
type Memo @aws_api_key @aws_iam {
  heading: String
  sealed: String @aws_iam
}
type Query {
  memo: Memo @aws_api_key @aws_iam
}
"""

MEMO = {"heading": "quarterly-plan", "sealed": "vault-combination"}

RESOLVER_JS = (
    "export function request(ctx) {\n"
    f"  return {{ payload: {json.dumps(MEMO)} }};\n"
    "}\n"
    "export function response(ctx) {\n"
    "  return ctx.result;\n"
    "}\n"
)

QUERY = json.dumps({"query": "query { memo { heading sealed } }"})


def _undo_unless_gone(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(probe, ok, what: str, limit_s: float = 120.0):
    """Repeat ``probe()`` until ``ok(result)``; raise naming ``what`` and the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        got = probe()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {what}; last answer {got!r}")
        time.sleep(2)


def _post(ctx, url: str, headers: dict):
    """POST the memo query; ``(status, body)``, or ``(None, reason)`` while the host does not answer."""
    try:
        resp = requests.post(url, data=QUERY, headers=headers, timeout=30, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _signed_headers(ctx, url: str) -> dict:
    """Headers that carry a SigV4 signature for ``appsync`` over the memo query."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=QUERY,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _served(answer) -> bool:
    status, body = answer
    return status == 200 and isinstance(body, dict) and isinstance(body.get("data"), dict)


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On a type that admits API_KEY and AWS_IAM, a field marked @aws_iam answers a SigV4 caller and
    is nulled with one Unauthorized error for an API-key caller, whose other fields still resolve.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-memo-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[{"authenticationType": "API_KEY"}],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo_unless_gone(lambda a=api_id: appsync.delete_graphql_api(apiId=a),
                                     "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"unexpected apiId shape {api_id!r}"

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _until(lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda r: r["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"),
                   "the schema to build")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"

    appsync.create_data_source(apiId=api_id, name="memo_source", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="memo", dataSourceName="memo_source",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=RESOLVER_JS,
    )
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # A SigV4 caller passes both the type-level and the field-level directive.
    status, body = _until(lambda: _post(ctx, url, _signed_headers(ctx, url)), _served,
                          "the endpoint to serve a signed caller")
    assert body == {"data": {"memo": MEMO}}, f"the SigV4 caller read the memo as {body!r}"

    # An API-key caller passes the type but not the narrowed field.
    status, body = _until(lambda: _post(ctx, url, {"Content-Type": "application/json",
                                                   "x-api-key": key}),
                          _served, "the endpoint to serve the new API key")
    assert body["data"] == {"memo": {"heading": MEMO["heading"], "sealed": None}}, (
        f"expected the heading for the API key and a null sealed field, got {body!r}"
    )
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", "Not Authorized to access sealed on type Memo", ["memo", "sealed"])
    assert got == want, f"expected the API-key refusal {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
