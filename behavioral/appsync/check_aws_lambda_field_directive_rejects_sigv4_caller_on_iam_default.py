"""aws-lambda-field-directive-rejects-sigv4-caller-on-iam-default."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-lambda-field-directive-rejects-sigv4-caller-on-iam-default"
GROUP = "auth-directives"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query }
type Query {
  turnstile: String @aws_lambda
  concourse: String @aws_lambda @aws_iam
}
"""

ANSWERS = {"turnstile": "turnstile-open", "concourse": "concourse-open"}

# Admits exactly the tokens that begin with "badge-"; every other token is refused.
AUTHORIZER = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    return {"isAuthorized": token.startswith("badge-")}
"""

TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})

QUERY = json.dumps({"query": "query { turnstile concourse }"})


def _undo_unless_gone(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _sweep_log_group(logs, name: str, limit_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps reappearing."""
    stop = time.monotonic() + limit_s
    clean = 0
    while True:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
            if clean == 3:
                return
        if time.monotonic() > stop:
            raise AssertionError(f"log group {name} still present after {limit_s}s")
        time.sleep(2)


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


def _zip_authorizer() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", AUTHORIZER)
    return buf.getvalue()


def _make_function(lam, name: str, role_arn: str) -> str:
    """Create the authorizer, retrying only while Lambda cannot yet assume the new role."""
    code = _zip_authorizer()
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": code}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _post(ctx, url: str, headers: dict):
    """POST the query; ``(status, body)``, or ``(None, reason)`` while the host does not answer."""
    try:
        resp = requests.post(url, data=QUERY, headers=headers, timeout=30, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _signed_headers(ctx, url: str) -> dict:
    """Headers that carry a SigV4 signature for ``appsync`` over the query."""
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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On an AWS_IAM-default API with a Lambda authorizer added, an @aws_lambda-only field is nulled
    with one Unauthorized error for a SigV4 caller, while its @aws_lambda @aws_iam sibling answers
    and a caller the authorizer admits reads both fields.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-gate-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo_unless_gone(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-gate-")
    ctx.on_cleanup(lambda n=f"/aws/lambda/{fn}": _sweep_log_group(logs, n))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_undo_unless_gone(lambda n=fn: lam.delete_function(FunctionName=n),
                                     "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-gate-api-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[{
            "authenticationType": "AWS_LAMBDA",
            "lambdaAuthorizerConfig": {"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        }],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo_unless_gone(lambda a=api_id: appsync.delete_graphql_api(apiId=a),
                                     "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"unexpected apiId shape {api_id!r}"
    lam.add_permission(FunctionName=fn, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api["arn"])

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _until(lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda r: r["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"),
                   "the schema to build")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"
    appsync.create_data_source(apiId=api_id, name="fixed_source", type="NONE")
    for field, value in ANSWERS.items():
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="fixed_source",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=(f"export function request(ctx) {{ return {{ payload: {json.dumps(value)} }}; }}\n"
                  "export function response(ctx) { return ctx.result; }\n"),
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # A caller the authorizer admits reads both fields, so the authorizer path is live.
    badge = {"Content-Type": "application/json", "Authorization": ctx.unique_name("badge-")}
    status, body = _until(lambda: _post(ctx, url, badge), _served,
                          "the endpoint to serve the authorizer's caller")
    assert body == {"data": ANSWERS}, f"the admitted Lambda caller read {body!r}"

    # The SigV4 caller passes IAM but not the Lambda-only field.
    status, body = _until(lambda: _post(ctx, url, _signed_headers(ctx, url)), _served,
                          "the endpoint to serve a signed caller")
    assert body["data"] == {"turnstile": None, "concourse": ANSWERS["concourse"]}, (
        f"expected a null @aws_lambda field and the shared field for SigV4, got {body!r}"
    )
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", "Not Authorized to access turnstile on type Query", ["turnstile"])
    assert got == want, f"expected the SigV4 refusal {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
