"""lambda-data-source-resolves-field-with-function-result."""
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

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-data-source-resolves-field-with-function-result"
GROUP = "data-sources"
SERVICES = ["appsync", "lambda"]

_MARK = {"sim2real": CHECK}
_SDL = (
    "schema { query: Query }\n"
    "type Product { value: Int, by: String }\n"
    "type Query { triple(n: Int!): Product }\n"
)
_FUNCTION = (
    "def handler(event, context):\n"
    "    n = event['arguments']['n']\n"
    "    return {'value': n * 3, 'by': context.function_name}\n"
)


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


def _role(ctx, iam, principal, policy=None):
    """A role trusted by one service principal, with an optional inline policy; returns its ARN."""
    name = ctx.unique_name("sim2real-xsvc-asd-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(policy))
        ctx.on_cleanup(
            _gone_ok(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke"), "NoSuchEntity"
            )
        )
    return arn


def _function(ctx, lam, logs, role_arn):
    """The resolver function; returns (name, arn)."""
    name = ctx.unique_name("sim2real-xsvc-asd-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resolver.py", _FUNCTION)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="resolver.handler",
                Code={"ZipFile": buf.getvalue()},
                Timeout=10,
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


def _signed_query(ctx, url, n):
    """POST a SigV4-signed GraphQL query for triple(n); returns (status, parsed body)."""
    target = ctx.endpoint_url(url)
    body = json.dumps({"query": "query Q($n: Int!) { triple(n: $n) { value by } }",
                       "variables": {"n": n}}).encode()
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "no signing keys are available from ctx.subprocess_env()"
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    signed = AWSRequest(
        method="POST", url=target, data=body, headers={"Content-Type": "application/json"}
    )
    SigV4Auth(creds, "appsync", ctx.region).add_auth(signed)
    req = urllib.request.Request(target, data=body, method="POST", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An AWS_LAMBDA data source needs its lambdaConfig; given the function's ARN, a resolver on it
    answers a signed query with the value that function computed from the query's arguments.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/resolver-reference-lambda-js.html
    """
    sync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn_role = _role(ctx, iam, "lambda.amazonaws.com")
    fn_name, fn_arn = _function(ctx, lam, logs, fn_role)
    source_role = _role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
        },
    )

    api = sync.create_graphql_api(
        name=ctx.unique_name("sim2real-xsvc-asd-api-"), authenticationType="AWS_IAM", tags=_MARK
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: sync.delete_graphql_api(apiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{26}", api_id), (
        f"CreateGraphqlApi returned an apiId of {len(api_id)} characters"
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

    code, message = _refusal(
        lambda: sync.create_data_source(
            apiId=api_id, name="bare", type="AWS_LAMBDA", serviceRoleArn=source_role
        )
    )
    assert (code, message) == ("BadRequestException", "Missing Lambda data source config"), (
        f"an AWS_LAMBDA data source with no lambdaConfig gave {(code, message)!r}"
    )

    source = sync.create_data_source(
        apiId=api_id,
        name="tripler",
        type="AWS_LAMBDA",
        serviceRoleArn=source_role,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )["dataSource"]
    assert source["lambdaConfig"] == {"lambdaFunctionArn": fn_arn}, (
        f"lambdaConfig read back as {source.get('lambdaConfig')!r}"
    )
    names = sorted(
        d["name"]
        for page in sync.get_paginator("list_data_sources").paginate(apiId=api_id)
        for d in page["dataSources"]
    )
    assert names == ["tripler"], f"only the configured data source may exist, got {names!r}"

    sync.create_resolver(
        apiId=api_id, typeName="Query", fieldName="triple", dataSourceName="tripler"
    )

    n = int(uuid.uuid4().hex[:4], 16) + 1
    url = api["uris"]["GRAPHQL"]
    # The data source's role is new; AppSync fails the field until IAM lets it invoke.
    for attempt in range(10):
        status, body = _signed_query(ctx, url, n)
        if status != 200 or not body.get("errors"):
            break
        time.sleep(min(2 ** attempt, 10))
    assert (status, body) == (200, {"data": {"triple": {"value": 3 * n, "by": fn_name}}}), (
        f"triple({n}) answered {status} {body!r}, expected value {3 * n} from the function"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
