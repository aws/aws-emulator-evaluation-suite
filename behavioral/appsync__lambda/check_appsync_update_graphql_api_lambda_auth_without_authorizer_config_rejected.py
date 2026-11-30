"""appsync-update-graphql-api-lambda-auth-without-authorizer-config-rejected."""
from __future__ import annotations

import io
import json
import secrets
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appsync-update-graphql-api-lambda-auth-without-authorizer-config-rejected"
GROUP = "authorization"
SERVICES = ["appsync", "lambda"]

_SDL = "schema { query: Query }\ntype Query { ping: String }\n"

_PONG = """
export function request(ctx) {
  return { payload: null };
}

export function response(ctx) {
  return 'pong';
}
"""

# Admits only the one token the check holds, and even then denies the API's only field.
_AUTHORIZER = """
import os


def handler(event, context):
    return {
        "isAuthorized": event.get("authorizationToken") == os.environ["ADMIT"],
        "deniedFields": ["Query.ping"],
        "ttlOverride": 0,
    }
"""

_PING = "query { ping }"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _zip(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _reap_log_group(logs, name, budget_s=30.0):
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    end = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _gone(undo, *missing):
    """Cleanup that raises on a failed delete unless the error says the resource is already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _wait_for(ctx, probe, done, what, cap_s=120.0):
    """Read ``probe()`` every 2 s until ``done`` holds; raise naming the last read otherwise."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(1.0, min(cap_s, left - 5.0))
    end = time.monotonic() + limit
    seen = None
    while True:
        seen = probe()
        if done(seen):
            return seen
        if time.monotonic() >= end:
            raise AssertionError(f"{what} did not happen within {limit:.0f}s; last read {seen!r}")
        time.sleep(2)


def _signing_keys(ctx):
    """The keys the check's clients sign with, as ``ctx.subprocess_env()`` hands them to a tool."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no keys to sign the GraphQL request with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN"))


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        unchecked = ssl.create_default_context()
        unchecked.check_hostname = False
        unchecked.verify_mode = ssl.CERT_NONE
        return unchecked
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, token=None):
    """POST the ping query, SigV4-signed when ``token`` is None, else carrying it as Authorization."""
    body = json.dumps({"query": _PING}).encode()
    request = AWSRequest(method="POST", url=url, data=body,
                         headers={"content-type": "application/json"})
    if token is None:
        keys = _signing_keys(ctx)
        SigV4Auth(keys, "appsync", ctx.region).add_auth(request)
    else:
        request.headers["Authorization"] = token
    req = urllib.request.Request(url, data=body, method="POST", headers=dict(request.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _first_error_type(reply):
    """The errorType of the reply's first GraphQL error, or None."""
    errors = reply[1].get("errors") or [{}]
    return errors[0].get("errorType")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """UpdateGraphqlApi to AWS_LAMBDA is refused without lambdaAuthorizerConfig and leaves IAM auth in
    force; with the authorizer's ARN as authorizerUri, tokens reach the function and SigV4 stops working.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    Reference: https://docs.aws.amazon.com/appsync/latest/APIReference/API_UpdateGraphqlApi.html
    """
    appsync = ctx.client("appsync")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    api_name = ctx.unique_name("sim2real-xsvc-lauth-")
    api = appsync.create_graphql_api(
        name=api_name, authenticationType="AWS_IAM", introspectionConfig="DISABLED",
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id, api_arn = api["apiId"], api["arn"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    appsync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    status = _wait_for(ctx, lambda: appsync.get_schema_creation_status(apiId=api_id),
                       lambda s: s["status"] in ("SUCCESS", "FAILED"), "schema creation")
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    appsync.create_data_source(apiId=api_id, name="static", type="NONE")
    appsync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="ping", dataSourceName="static",
        runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"}, code=_PONG,
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    pong = (200, {"data": {"ping": "pong"}})
    control = _post(ctx, url)
    assert control == pong, f"the signed control read answered {control!r}"

    role = ctx.unique_name("sim2real-xsvc-lauth-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    token = secrets.token_hex(16)
    fn = ctx.unique_name("sim2real-xsvc-lauth-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_AUTHORIZER)}, Timeout=10, MemorySize=128,
                Environment={"Variables": {"ADMIT": token}}, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A role created moments ago is not yet assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(2 + attempt)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    lam.add_permission(FunctionName=fn, StatementId="appsync-authorizer",
                       Action="lambda:InvokeFunction", Principal="appsync.amazonaws.com",
                       SourceArn=api_arn)

    got = _refusal(lambda: appsync.update_graphql_api(
        apiId=api_id, name=api_name, authenticationType="AWS_LAMBDA"))
    assert got == ("BadRequestException", "Lambda Authorizer Config missing"), (
        f"AWS_LAMBDA without lambdaAuthorizerConfig was answered {got!r}"
    )
    kept = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert (kept["authenticationType"], kept.get("lambdaAuthorizerConfig")) == ("AWS_IAM", None), (
        f"the refused update changed the API: {kept['authenticationType']!r} "
        f"{kept.get('lambdaAuthorizerConfig')!r}"
    )
    control = _post(ctx, url)
    assert control == pong, f"after the refused update the signed read answered {control!r}"

    appsync.update_graphql_api(
        apiId=api_id, name=api_name, authenticationType="AWS_LAMBDA", introspectionConfig="DISABLED",
        lambdaAuthorizerConfig={"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0},
    )
    now = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert now["authenticationType"] == "AWS_LAMBDA", f"the API reads {now['authenticationType']!r}"
    assert now["lambdaAuthorizerConfig"]["authorizerUri"] == fn_arn, (
        f"the authorizerUri reads back as {now['lambdaAuthorizerConfig']!r}"
    )

    # The field error names the field the authorizer denied, so the function decided this request.
    admitted = _wait_for(ctx, lambda: _post(ctx, url, token), lambda r: r[0] == 200,
                         "the admitted token reaching the authorizer")
    assert admitted[1] == {"data": {"ping": None}, "errors": [{
        "path": ["ping"], "data": None, "errorType": "Unauthorized", "errorInfo": None,
        "locations": [{"line": 1, "column": 9, "sourceName": None}],
        "message": "Not Authorized to access ping on type Query",
    }]}, f"the admitted token's request answered {admitted!r}"

    refused = (401, {"errors": [{"errorType": "UnauthorizedException",
                                 "message": "You are not authorized to make this call."}]})
    # Until every host serves the switch, a bare token can still meet IAM's signature parser.
    wrong = _wait_for(ctx, lambda: _post(ctx, url, token[::-1]),
                      lambda r: r[0] != 200 and _first_error_type(r) != "IncompleteSignatureException",
                      "a token the authorizer rejects being refused")
    assert wrong == refused, f"a token the authorizer rejects was answered {wrong!r}"
    signed = _wait_for(ctx, lambda: _post(ctx, url), lambda r: r != pong,
                       "SigV4 no longer authorizing the API")
    assert signed == refused, f"a SigV4-signed request after the switch was answered {signed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
