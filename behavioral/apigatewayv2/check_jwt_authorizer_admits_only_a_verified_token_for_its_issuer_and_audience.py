"""jwt-authorizer-admits-only-a-verified-token-for-its-issuer-and-audience."""

from __future__ import annotations

import base64
import json
import ssl
import textwrap
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jwt-authorizer-admits-only-a-verified-token-for-its-issuer-and-audience"
GROUP = "auth"
SERVICES = ["apigatewayv2", "cognito-idp", "lambda", "iam", "dynamodb"]

_PREFIX = "sim2real-behav-agwv2jwtauth-"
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
    jwt = ((event.get("requestContext") or {}).get("authorizer") or {}).get("jwt") or {}
    claims = jwt.get("claims") or {}
    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"marker": os.environ["MARKER"], "sub": claims.get("sub")}),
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
    """A JWT authorizer trusting a Cognito pool admits its ID token for the configured audience and
    passes the sub claim on; it refuses with 401, never running the integration, a token failing
    JWKS verification, one for another app client, and one from another user pool.
    """
    marker = ctx.unique_name("sim2real-marker-")
    fn = _create_lambda(ctx, env={"MARKER": marker})
    pool_id = _user_pool(ctx, "pool")
    client_id = _app_client(ctx, pool_id)
    token = _id_token(ctx, pool_id, client_id)
    claims = _claims(token)
    issuer = claims.get("iss") or ""
    assert issuer.endswith(pool_id) and claims.get("aud") == client_id, (
        f"precondition: the ID token must name the pool as iss and the client as aud, got "
        f"iss={issuer!r} aud={claims.get('aud')!r}"
    )
    api, route_id = _http_api(ctx, fn, "GET /jwt", _jwt_auth(ctx, issuer, client_id))
    url = f"{ctx.stage_url(api['ApiEndpoint'], '$default').rstrip('/')}/jwt"
    _wait_route_live(ctx, url)

    agw = ctx.client("apigatewayv2")
    authorizers = agw.get_authorizers(ApiId=api["ApiId"])["Items"]
    assert len(authorizers) == 1, f"exactly one authorizer expected, got {len(authorizers)}"
    jwt_cfg = authorizers[0].get("JwtConfiguration") or {}
    assert (jwt_cfg.get("Issuer"), jwt_cfg.get("Audience")) == (issuer, [client_id]), (
        f"GetAuthorizers must read back the configured issuer and audience, got {jwt_cfg!r}"
    )

    # POSITIVE CONTROL: the issuer's own token for the configured audience is admitted.
    status, text, good_nonce = _settle_admitted(ctx, url, token)
    assert status == 200, f"a properly signed token must be admitted, got {status}"
    try:
        body = json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the integration must answer JSON ({len(text)} bytes)") from exc
    assert body.get("marker") == marker, (
        f"the integration must answer its marker, got {body.get('marker')!r}"
    )
    assert body.get("sub") == claims.get("sub"), (
        f"the integration must receive the token's sub claim, got {body.get('sub')!r}"
    )
    got = agw.get_route(ApiId=api["ApiId"], RouteId=route_id)
    assert got["AuthorizationType"] == "JWT", (
        f"the route must read back as JWT, got {got['AuthorizationType']!r}"
    )

    # NEGATIVE 1: same header and payload (iss/aud/exp untouched), signature bytes inverted.
    head_b64, payload_b64, sig_b64 = token.split(".")
    bad_sig = bytes(b ^ 0xFF for b in _b64url_decode(sig_b64))
    forged = f"{head_b64}.{payload_b64}.{base64.urlsafe_b64encode(bad_sig).rstrip(b'=').decode()}"
    assert _claims(forged) == claims, "precondition: the forged token must keep every claim"
    sig_nonce = f"badsig-{uuid.uuid4().hex}"
    _wait_route_live(ctx, url)  # a 404 must never stand in for the 401 below
    status, text = _http(ctx, "GET", url, _bearer(forged, sig_nonce))
    assert status == 401, (
        f"a token whose signature does not verify against the issuer's JWKS must be refused "
        f"with 401, got {status}"
    )
    assert marker not in text, "the refused request's response carried the marker"

    # NEGATIVE 2: same pool (iss matches, signature valid), but aud is another app client.
    other_client = _app_client(ctx, pool_id)
    wrong_aud = _id_token(ctx, pool_id, other_client)
    c = _claims(wrong_aud)
    assert c.get("iss") == issuer and c.get("aud") != client_id, (
        f"precondition: iss must match and aud must differ, got iss={c.get('iss')!r} "
        f"aud={c.get('aud')!r}"
    )
    aud_nonce = f"badaud-{uuid.uuid4().hex}"
    _wait_route_live(ctx, url)  # a 404 must never stand in for the 401 below
    status, text = _http(ctx, "GET", url, _bearer(wrong_aud, aud_nonce))
    assert status == 401, (
        f"a token whose aud is not in the authorizer's Audience must be refused with 401, got "
        f"{status}"
    )
    assert marker not in text, "the refused request's response carried the marker"

    # NEGATIVE 3: a token signed by a different pool, so iss does not match the authorizer.
    other_pool = _user_pool(ctx, "otherpool")
    other_pool_client = _app_client(ctx, other_pool)
    wrong_iss = _id_token(ctx, other_pool, other_pool_client)
    assert _claims(wrong_iss).get("iss") != issuer, "precondition: iss must differ"
    iss_nonce = f"badiss-{uuid.uuid4().hex}"
    _wait_route_live(ctx, url)  # a 404 must never stand in for the 401 below
    status, text = _http(ctx, "GET", url, _bearer(wrong_iss, iss_nonce))
    assert status == 401, (
        f"a token from an issuer the authorizer does not trust must be refused with 401, got "
        f"{status}"
    )
    assert marker not in text, "the refused request's response carried the marker"

    # Read after every refusal has answered: an invocation it caused is already stored.
    hits = _ledger_hits(ctx, fn)
    assert hits.get(good_nonce) == 1, (
        f"the accepted request must run the integration exactly once, ledger: {hits!r}"
    )
    for refused in (sig_nonce, aud_nonce, iss_nonce):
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


def _wait_route_live(ctx, url, timeout_s=120.0):
    """Wait until the stage answers the route with anything but 404 (the route is deployed).

    Run ahead of any status assertion so a not-yet-deployed route (404) is never read as,
    or substituted for, the status under test."""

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
    """An HTTP API with one Lambda-proxy route and an auto-deployed $default stage.

    ``route_auth`` is a CreateRoute auth kwargs dict, or a callable of the ApiId returning one.
    """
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
    auth = route_auth(api_id) if callable(route_auth) else route_auth
    route_id = agw.create_route(
        ApiId=api_id, RouteKey=route_key, Target=f"integrations/{integration_id}", **auth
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


def _user_pool(ctx, label):
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(PoolName=_name(ctx, label), UserPoolTags=_TAGS)["UserPool"][
        "Id"
    ]
    ctx.on_cleanup(lambda: idp.delete_user_pool(UserPoolId=pool_id))
    return pool_id


def _app_client(ctx, pool_id):
    idp = ctx.client("cognito-idp")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=_name(ctx, "client"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    )
    return client_id


def _id_token(ctx, pool_id, client_id):
    """A Cognito ID token (aud = client_id, iss = the pool) for a fresh confirmed user."""
    idp = ctx.client("cognito-idp")
    username = _name(ctx, "user")
    password = f"Sim2real-{uuid.uuid4().hex[:12]}Aa1!"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        TemporaryPassword=password,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": f"{uuid.uuid4().hex[:12]}@example.com"}],
    )
    ctx.on_cleanup(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return auth["AuthenticationResult"]["IdToken"]


def _b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _claims(token):
    try:
        return json.loads(_b64url_decode(token.split(".")[1]))
    except (IndexError, ValueError) as exc:
        raise AssertionError(f"the issuer returned a token that is not a JWS: {exc}") from exc


def _jwt_auth(ctx, issuer, audience):
    """CreateRoute kwargs factory: a JWT authorizer on the Authorization header."""

    def _factory(api_id):
        authorizer_id = ctx.client("apigatewayv2").create_authorizer(
            ApiId=api_id,
            Name=_name(ctx, "jwt"),
            AuthorizerType="JWT",
            IdentitySource=["$request.header.Authorization"],
            JwtConfiguration={"Issuer": issuer, "Audience": [audience]},
        )["AuthorizerId"]
        return {"AuthorizationType": "JWT", "AuthorizerId": authorizer_id}

    return _factory


def _bearer(token, nonce):
    return {"Authorization": f"Bearer {token}", _NONCE_HEADER: nonce}


def _settle_admitted(ctx, url, token, timeout_s=120.0):
    """Retry a valid-token GET until the route answers anything but 404.

    Retried: 404 (the route is not deployed yet) and connection errors (DNS/TLS
    settling). A 401 or 403 returns at once, like any other status, so an authorizer that
    refuses a valid token fails the caller's 200 assertion instead of being waited out. The last
    attempt at the deadline also returns. A 404 is never treated as admission. Returns
    (status, text, nonce) of the last attempt."""
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    while True:
        nonce = f"good-{uuid.uuid4().hex}"
        try:
            status, text = _http(ctx, "GET", url, _bearer(token, nonce))
        except OSError as exc:
            status, text = None, f"connection error: {exc}"
        if status not in (None, 404) or time.monotonic() >= deadline:
            if status in (None, 404) and _budget_spent(ctx):
                raise TimeoutError(
                    "the valid token admitted: "
                    "the run budget ended first; not graded"
                )
            return status, text, nonce
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
