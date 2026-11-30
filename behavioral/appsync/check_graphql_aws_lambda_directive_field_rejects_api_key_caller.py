"""graphql-aws-lambda-directive-field-rejects-api-key-caller."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-aws-lambda-directive-field-rejects-api-key-caller"
GROUP = "field-authorization-denied"
SERVICES = ["appsync"]

# `gated` admits only the Lambda mode; `shared` admits the Lambda mode and API keys.
SCHEMA = """
type Query {
  gated: String @aws_lambda
  shared: String @aws_lambda @aws_api_key
}
schema { query: Query }
"""

QUERY = "query Both { gated shared }"
FIELD_VALUES = {"gated": "gated-answer", "shared": "shared-answer"}
TOKEN = "letmein-authorizer-token"

AUTHORIZER = (
    "def handler(event, context):\n"
    f"    return {{'isAuthorized': event.get('authorizationToken') == {TOKEN!r}}}\n"
)

TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _reap_log_group(logs, name, budget_s=120.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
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
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} still reappearing after {budget_s:.0f}s")
            time.sleep(2.0)


def _wait_for(read, done, what, budget_s=150.0):
    stop = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last={result!r}")
        time.sleep(2.0)


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authorizer.py", source)
    return buf.getvalue()


def _make_function(lam, name, role_arn):
    """Create the authorizer, retrying while the new role is not yet assumable by Lambda."""
    attempt = 0
    while True:
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="authorizer.handler", Code={"ZipFile": _zip(AUTHORIZER)},
                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            attempt += 1
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 8:
                raise
            time.sleep(min(2 ** attempt, 15))


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, headers):
    body = json.dumps({"query": QUERY}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json", **headers}
    )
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


def _answered(result):
    status, doc = result
    return status == 200 and isinstance(doc, dict) and isinstance(doc.get("data"), dict)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An @aws_lambda-only field is refused to an API-key caller as a null with an Unauthorized entry,
    while its @aws_lambda @aws_api_key sibling resolves and a Lambda-authorized caller gets both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    svc = ctx.client("appsync")

    role = ctx.unique_name("sim2real-lamdir-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-lamdir-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(lam, fn, role_arn)
    ctx.on_cleanup(_guard(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-lamdir-"),
        authenticationType="API_KEY",
        additionalAuthenticationProviders=[{
            "authenticationType": "AWS_LAMBDA",
            "lambdaAuthorizerConfig": {"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
        }],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="appsync-invoke", Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com", SourceArn=api["arn"],
    )

    svc.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(
        lambda: svc.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "ACTIVE", "FAILED"),
        "schema creation to finish",
    )
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    source = svc.create_data_source(apiId=api_id, name="constant", type="NONE")["dataSource"]["name"]
    for field, value in FIELD_VALUES.items():
        svc.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=source,
            requestMappingTemplate=json.dumps({"version": "2018-05-29", "payload": value}),
            responseMappingTemplate="$util.toJson($context.result)",
        )
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, doc = _wait_for(lambda: _post(ctx, url, {"x-api-key": key}), _answered,
                            "an API-key caller to be answered")
    assert status == 200, f"expected HTTP 200 with partial data for the API key, got {status} {doc!r}"
    data = doc["data"]
    assert data.get("shared") == "shared-answer", (
        f"expected the @aws_lambda @aws_api_key field to resolve for an API key, got {data!r}"
    )
    assert "gated" in data and data["gated"] is None, (
        f"expected the @aws_lambda-only field present and null for an API key, got {data!r}"
    )
    errors = doc.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", "Not Authorized to access gated on type Query", ["gated"])
    assert got == want, f"expected the API-key refusal {want!r}, got {got!r}"

    status, doc = _wait_for(lambda: _post(ctx, url, {"Authorization": TOKEN}), _answered,
                            "a Lambda-authorized caller to be answered")
    assert status == 200, f"expected HTTP 200 for the authorized token, got {status} {doc!r}"
    assert doc["data"] == FIELD_VALUES, (
        f"expected a Lambda-authorized caller to resolve both fields {FIELD_VALUES!r}, got {doc!r}"
    )
    assert not doc.get("errors"), f"expected no errors for the Lambda caller, got {doc['errors']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
