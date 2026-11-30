"""update-graphql-api-to-aws-lambda-without-authorizer-config-rejected."""
from __future__ import annotations

import io
import json
import re
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-graphql-api-to-aws-lambda-without-authorizer-config-rejected"
GROUP = "authorization"
SERVICES = ["appsync", "lambda"]

_MARK = {"sim2real": CHECK}
_SDL = "schema { query: Query }\ntype Query { probe: String }\n"
# Authorizes only the token the check minted, and even then withholds the API's one field, so
# the API serves no data to any caller.
_AUTHORIZER = (
    "import os\n"
    "def handler(event, context):\n"
    "    ok = event.get('authorizationToken') == os.environ['EXPECTED']\n"
    "    return {'isAuthorized': ok, 'deniedFields': ['Query.probe'], 'ttlOverride': 0}\n"
)
_QUERY = json.dumps({"query": "query { probe }"}).encode()


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success raises naming its result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _gone_ok(undo, *codes):
    """A teardown that treats only the named not-found codes as already deleted."""

    def inner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return inner


def _reap_log_group(logs, name, reads=3, pause=2.0, budget=120.0):
    """Delete a log group until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone_ok(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget}s")
            time.sleep(pause)


def _authorizer(ctx, lam, iam, logs, expected):
    """The authorizer function under a fresh trust-only role; returns (name, arn)."""
    role = ctx.unique_name("sim2real-xsvc-asa-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    name = ctx.unique_name("sim2real-xsvc-asa-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("authz.py", _AUTHORIZER)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="authz.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=10,
                Environment={"Variables": {"EXPECTED": expected}},
                Tags=_MARK,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    fn_shape = rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(name)}"
    assert re.fullmatch(fn_shape, arn), (
        f"CreateFunction FunctionArn should be the unqualified ARN of function {name} "
        f"in this account and Region; got {len(arn)} chars"
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _tls(ctx):
    """The TLS context for the check's own HTTPS call, as ``ctx.http_verify`` asks."""
    verify = ctx.http_verify
    if verify is False:
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        return unverified
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, token):
    """POST the probe query with an Authorization header; returns (status, parsed body)."""
    req = urllib.request.Request(
        ctx.endpoint_url(url),
        data=_QUERY,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": token},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _first_admitted(ctx, url, token, budget=120.0):
    """POST until the endpoint stops answering 401, which a new authorization mode can give
    until it applies; returns that first other answer."""
    deadline = time.monotonic() + budget
    while True:
        status, body = _post(ctx, url, token)
        if status != 401:
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint still answered 401 to the minted token after {budget}s")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Switching an API to AWS_LAMBDA without a lambdaAuthorizerConfig is refused and leaves it
    unchanged; with authorizerUri set, the function's verdict and deniedFields decide each request.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    sync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    token = f"tok-{uuid.uuid4().hex}"
    fn_name, fn_arn = _authorizer(ctx, lam, iam, logs, token)

    api_name = ctx.unique_name("sim2real-xsvc-asa-api-")
    api = sync.create_graphql_api(name=api_name, authenticationType="AWS_IAM", tags=_MARK)[
        "graphqlApi"
    ]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _gone_ok(lambda: sync.delete_graphql_api(apiId=api_id), "NotFoundException")
    )
    assert re.fullmatch(r"[a-z0-9]{26}", api_id), (
        f"CreateGraphqlApi returned an apiId of {len(api_id)} characters"
    )
    arn_shape = rf"arn:aws[a-z-]*:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/{api_id}"
    assert re.fullmatch(arn_shape, api["arn"]), (
        "CreateGraphqlApi returned an arn not shaped arn:<partition>:appsync:<region>:<account>:apis/<apiId>"
    )
    sync.start_schema_creation(apiId=api_id, definition=_SDL.encode())
    deadline = time.monotonic() + 120
    while True:
        status = sync.get_schema_creation_status(apiId=api_id)
        if status["status"] in ("SUCCESS", "FAILED"):
            break
        assert time.monotonic() < deadline, f"schema creation still {status!r} after 120s"
        time.sleep(2)
    assert status["status"] == "SUCCESS", f"schema creation ended {status!r}"
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="appsync-authorize",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["arn"],
    )

    code, message = _refusal(
        lambda: sync.update_graphql_api(
            apiId=api_id, name=api_name, authenticationType="AWS_LAMBDA"
        )
    )
    assert (code, message) == ("BadRequestException", "Lambda Authorizer Config missing"), (
        f"AWS_LAMBDA with no lambdaAuthorizerConfig gave {(code, message)!r}"
    )
    after = sync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert after["authenticationType"] == "AWS_IAM" and "lambdaAuthorizerConfig" not in after, (
        f"the refused update must leave the API on AWS_IAM, got "
        f"{after['authenticationType']!r} with {after.get('lambdaAuthorizerConfig')!r}"
    )

    config = {"authorizerUri": fn_arn, "authorizerResultTtlInSeconds": 0}
    sync.update_graphql_api(
        apiId=api_id,
        name=api_name,
        authenticationType="AWS_LAMBDA",
        lambdaAuthorizerConfig=config,
    )
    switched = sync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert switched["authenticationType"] == "AWS_LAMBDA", (
        f"the update left authenticationType {switched['authenticationType']!r}"
    )
    assert switched["lambdaAuthorizerConfig"]["authorizerUri"] == fn_arn, (
        f"authorizerUri read back as {switched['lambdaAuthorizerConfig']!r}"
    )

    url = switched["uris"]["GRAPHQL"]
    status, body = _first_admitted(ctx, url, token)
    assert status == 200, f"the minted token was never admitted: last answer {status} {body!r}"
    withheld = {
        "data": {"probe": None},
        "errors": [
            {
                "path": ["probe"],
                "data": None,
                "errorType": "Unauthorized",
                "errorInfo": None,
                "locations": [{"line": 1, "column": 9, "sourceName": None}],
                "message": "Not Authorized to access probe on type Query",
            }
        ],
    }
    assert body == withheld, f"the admitted request must have probe withheld, got {body!r}"

    status, body = _post(ctx, url, f"tok-{uuid.uuid4().hex}")
    assert (status, body) == (401, {
        "errors": [
            {
                "errorType": "UnauthorizedException",
                "message": "You are not authorized to make this call.",
            }
        ]
    }), (
        f"a token the authorizer refuses answered {status} {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
