"""http-api-iam-route-admits-only-a-valid-sigv4-signature."""

from __future__ import annotations

import json
import ssl
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from io import BytesIO

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-iam-route-admits-only-a-valid-sigv4-signature"
GROUP = "auth"
SERVICES = ["apigatewayv2", "lambda", "iam", "dynamodb"]

_PREFIX = "sim2real-behav-agwv2iamauth-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": _PREFIX.rstrip("-")}
_MARK = [{"Key": "sim2real", "Value": CHECK}]
_NONCE_HEADER = "x-sim2real-nonce"

_HANDLER = """
import json
import os

import boto3

_LEDGER = boto3.resource("dynamodb").Table(os.environ["LEDGER"])


# Count this invocation under key before answering, so a reply proves it is stored.
def _record(key):
    _LEDGER.update_item(
        Key={"nonce": key},
        UpdateExpression="ADD hits :one",
        ExpressionAttributeValues={":one": 1},
    )


def lambda_handler(event, context):
    nonce = (event.get("headers") or {}).get("x-sim2real-nonce", "none")
    _record(nonce)
    iam = ((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(
            {"marker": os.environ["MARKER"], "nonce": nonce, "accountId": iam.get("accountId")}
        ),
    }
"""


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """An AWS_IAM HTTP API route serves a validly SigV4-signed GET, with the caller's account in
    requestContext.authorizer.iam, and refuses with 403 a forged signature, a forged
    X-Amz-Credential query and an unsigned request, none of which runs the integration.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html
    """
    marker = ctx.unique_name("sim2real-marker-")
    fn = _create_lambda(ctx, env={"MARKER": marker})
    api, route_id = _http_api(ctx, fn, "GET /iam", {"AuthorizationType": "AWS_IAM"})
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default').rstrip('/')}/iam"
    _wait_route_live(ctx, url)

    # POSITIVE CONTROL first: poll a validly signed GET until the route serves it, so every
    # refusal below is measured against a route that already serves a signed request.
    signed_nonce, status, text = _signed_until_served(ctx, url)
    assert status == 200, f"a validly signed GET must return 200, got {status}"
    try:
        body = json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the integration must answer JSON ({len(text)} bytes)") from exc
    assert body.get("marker") == marker, (
        f"the integration must answer its marker, got {body.get('marker')!r}"
    )
    assert body.get("nonce") == signed_nonce, (
        f"the integration must echo this request's nonce header, got {body.get('nonce')!r}"
    )
    assert body.get("accountId") == ctx.account, (
        f"the integration must see the signing caller's account id, got {body.get('accountId')!r}"
    )

    # NEGATIVE 1: a correctly-shaped SigV4 Authorization whose signature hex is all zeros.
    forged_nonce = f"forged-{uuid.uuid4().hex}"
    headers = _sigv4_headers(ctx, url, {_NONCE_HEADER: forged_nonce})
    auth = headers["Authorization"]
    sig_at = auth.rindex("Signature=") + len("Signature=")
    headers["Authorization"] = auth[:sig_at] + "0" * len(auth[sig_at:])
    status, text = _http(ctx, "GET", url, headers)
    assert status == 403, (
        f"a forged SigV4 signature on an AWS_IAM route must be refused with 403, got {status}"
    )
    assert marker not in text, "the forged request's response carried the integration marker"

    # NEGATIVE 2: a presigned-style query whose X-Amz-Credential names AKIAIOSFODNN7EXAMPLE,
    # AWS's published documentation example access key id, which no account holds.
    cred_nonce = f"forgedcred-{uuid.uuid4().hex}"
    now = time.gmtime()
    amz_date = time.strftime("%Y%m%dT%H%M%SZ", now)
    scope = f"{time.strftime('%Y%m%d', now)}/{ctx.region}/execute-api/aws4_request"
    query = urllib.parse.urlencode(
        {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": f"AKIAIOSFODNN7EXAMPLE/{scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": "300",
            "X-Amz-SignedHeaders": "host",
            "X-Amz-Signature": "0" * 64,
        }
    )
    status, text = _http(ctx, "GET", f"{url}?{query}", {_NONCE_HEADER: cred_nonce})
    assert status == 403, (
        f"a query SigV4 with a forged X-Amz-Credential must be refused with 403, got {status}"
    )
    assert marker not in text, "the forged-credential response carried the integration marker"

    # NEGATIVE 3: the same route with no signature at all.
    unsigned_nonce = f"unsigned-{uuid.uuid4().hex}"
    status, text = _http(ctx, "GET", url, {_NONCE_HEADER: unsigned_nonce})
    assert status == 403, (
        f"an unsigned request to an AWS_IAM route must be refused with 403, got {status}"
    )
    assert marker not in text, "the unsigned request's response carried the marker"

    got = ctx.client("apigatewayv2").get_route(ApiId=api["ApiId"], RouteId=route_id)
    assert (got["RouteKey"], got["AuthorizationType"]) == ("GET /iam", "AWS_IAM"), (
        f"GetRoute must read back RouteKey 'GET /iam' with AWS_IAM, got "
        f"{(got['RouteKey'], got['AuthorizationType'])!r}"
    )

    # Read after every refusal has answered: an invocation it caused is already stored.
    hits = _ledger_hits(ctx, fn)
    assert hits.get(signed_nonce) == 1, (
        f"the accepted request must run the integration exactly once, ledger: {hits!r}"
    )
    for refused in (forged_nonce, cred_nonce, unsigned_nonce):
        assert refused not in hits, (
            f"a refused request still ran the integration, ledger: {hits!r}"
        )


# ===== plumbing =====


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _http(ctx, method, url, headers=None, body=None, timeout_s=40):
    """(status, text). A 4xx/5xx is a RESULT, not an exception."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(
            req, timeout=timeout_s, context=_ssl_context(ctx.http_verify)
        ) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _frozen_credentials(ctx):
    """The harness's per-run credentials, frozen: ctx.subprocess_env(), never ambient."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")).get_frozen_credentials()


def _sigv4_headers(ctx, url, extra):
    """Headers of a GET to url signed for execute-api with the caller's own credentials."""
    creds = _frozen_credentials(ctx)
    req = AWSRequest(method="GET", url=url, headers=dict(extra))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the run's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(ctx, probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result), within the run budget; RAISES on timeout."""
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if _budget_spent(ctx):
        raise TimeoutError(f"{description}: the run budget ended first; not graded")
    raise AssertionError(f"{description} not met within {timeout_s:.0f}s. Last result: {last!r}")


def _signed_until_served(ctx, url, timeout_s=90.0):
    """Send a fresh validly signed GET until it returns 200: reads first, 2 s between reads.

    A connection error (DNS/TLS settling, a reset) is retried like a non-200; its status is
    the error's type name. Returns (nonce, status, text) of the last attempt; the caller
    asserts it."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    while True:
        nonce = f"signed-{uuid.uuid4().hex}"
        try:
            status, text = _http(
                ctx, "GET", url, _sigv4_headers(ctx, url, {_NONCE_HEADER: nonce})
            )
        except OSError as exc:
            status, text = type(exc).__name__, ""
        if status == 200 or time.monotonic() >= deadline:
            if status != 200 and _budget_spent(ctx):
                raise TimeoutError("the signed GET served: the run budget ended first; not graded")
            return nonce, status, text
        time.sleep(2.0)


def _wait_route_live(ctx, url, timeout_s=150.0):
    """Wait until the stage answers the route with anything but 404 (the route is deployed)."""

    def _probe():
        try:
            return _http(ctx, "GET", url)[0]
        except OSError as exc:  # DNS/TLS still settling
            return f"connection error: {exc}"

    _poll_until(
        ctx,
        _probe,
        lambda s: isinstance(s, int) and s != 404,
        timeout_s=timeout_s,
        interval_s=2.0,
        description=f"route {url} deployed",
    )


def _ledger(ctx):
    """A DynamoDB table the integration counts each invocation in, keyed by the request's nonce.

    The integration writes before it answers, and a Lambda-proxy integration answers the caller
    synchronously, so once a response is back its invocation (if any) is already readable.
    """
    ddb = ctx.client("dynamodb")
    name = _name(ctx, "ledger")
    desc = ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{"AttributeName": "nonce", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "nonce", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["TableDescription"]
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    _poll_until(
        ctx,
        lambda: ddb.describe_table(TableName=name)["Table"]["TableStatus"],
        lambda s: s == "ACTIVE",
        timeout_s=120.0,
        description=f"ledger table {name} reaching ACTIVE",
    )
    return {"name": name, "arn": desc["TableArn"]}


def _ledger_hits(ctx, fn):
    """{nonce key: invocation count} as stored now, read strongly consistently."""
    pages = (
        ctx.client("dynamodb")
        .get_paginator("scan")
        .paginate(TableName=fn["ledger"], ConsistentRead=True)
    )
    return {
        item["nonce"]["S"]: int(item["hits"]["N"])
        for page in pages
        for item in page.get("Items", [])
    }


def _create_lambda(ctx, env):
    """A python Lambda running _HANDLER with its own execution role; waits for State=Active."""
    iam = ctx.client("iam")
    role_name = _name(ctx, "role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=_MARK + [{"Key": k, "Value": v} for k, v in _TAGS.items()],
    )["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    # No log permissions: the integration reports through the ledger, and a log group the
    # function created after teardown would outlive the check.
    ledger = _ledger(ctx)
    write = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": ledger["arn"]}
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="ledger-write", PolicyDocument=json.dumps(write)
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="ledger-write"))

    lam = ctx.client("lambda")
    name = _name(ctx, "fn")
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", textwrap.dedent(_HANDLER))
    kwargs = {
        "FunctionName": name,
        "Runtime": "python3.12",
        "Role": role["Arn"],
        "Handler": "lambda_function.lambda_handler",
        "Code": {"ZipFile": buf.getvalue()},
        "Timeout": 30,
        "MemorySize": 128,
        "Environment": {"Variables": {**env, "LEDGER": ledger["name"]}},
        "Tags": dict(_TAGS),
    }

    def _try_create():
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidParameterValueException":
                return None  # brand-new role not yet assumable by Lambda
            raise

    created = _poll_until(
        ctx,
        _try_create,
        lambda r: r is not None,
        timeout_s=120.0,
        interval_s=2.0,
        description=f"Lambda {name} created once its role became assumable",
    )
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    _poll_until(
        ctx,
        lambda: lam.get_function_configuration(FunctionName=name).get("State"),
        lambda s: s == "Active",
        timeout_s=120.0,
        description=f"Lambda {name} reaching State=Active",
    )
    # Invoke once directly until the function can write the ledger, so no request below can
    # meet a role whose ledger policy has not reached Lambda yet.
    warm = {
        "headers": {_NONCE_HEADER: "warmup"},
        "requestContext": {"routeKey": "warmup"},
        "queryStringParameters": {"nonce": "warmup"},
    }
    retired = [0]

    def _warm_invoke():
        r = lam.invoke(FunctionName=name, Payload=json.dumps(warm).encode())
        error = r.get("FunctionError")
        if error is not None:
            # Update the configuration before the next attempt, then retry until a ledger
            # write succeeds; the first successful write ends the poll.
            retired[0] += 1
            variables = {**kwargs["Environment"]["Variables"], "GENERATION": str(retired[0])}
            lam.update_function_configuration(
                FunctionName=name, Environment={"Variables": variables}
            )
            lam.get_waiter("function_updated_v2").wait(
                FunctionName=name,
                WaiterConfig={"Delay": 1, "MaxAttempts": int(_budget_s(ctx, 60.0))},
            )
        return error

    _poll_until(
        ctx,
        _warm_invoke,
        lambda e: e is None,
        timeout_s=120.0,
        description=f"Lambda {name} writing its ledger",
    )
    return {"name": name, "arn": created["FunctionArn"], "ledger": ledger["name"]}


def _http_api(ctx, fn, route_key, route_auth):
    """An HTTP API with one Lambda-proxy route and an auto-deployed $default stage."""
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(Name=_name(ctx, "httpapi"), ProtocolType="HTTP", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=api_id))
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=fn["arn"],
        IntegrationMethod="POST",
        PayloadFormatVersion="2.0",
    )["IntegrationId"]
    route_id = agw.create_route(
        ApiId=api_id, RouteKey=route_key, Target=f"integrations/{integration_id}", **route_auth
    )["RouteId"]
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    ctx.on_cleanup(lambda: agw.delete_stage(ApiId=api_id, StageName="$default"))
    ctx.client("lambda").add_permission(
        FunctionName=fn["name"],
        StatementId="apigw-invoke",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    return api, route_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
