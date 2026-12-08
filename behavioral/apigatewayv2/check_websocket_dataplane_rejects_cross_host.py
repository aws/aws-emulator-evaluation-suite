"""websocket-dataplane-rejects-cross-host."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import time
import uuid
import zipfile
from io import BytesIO
from urllib.parse import parse_qsl, urlencode, urlparse

from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-dataplane-rejects-cross-host"
GROUP = "auth"
SERVICES = ["apigatewayv2", "lambda", "iam", "dynamodb"]

_PREFIX = "sim2real-behav-agwv2wshost-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": _PREFIX.rstrip("-")}
_MARK = [{"Key": "sim2real", "Value": CHECK}]
_STAGE = "live"
_REFUSAL_BODY = '{"message":"Forbidden"}'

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
    route = (event.get("requestContext") or {}).get("routeKey")
    nonce = (event.get("queryStringParameters") or {}).get("nonce")
    if route == "echo":
        nonce = json.loads(event.get("body") or "{}").get("nonce")
        _record("echo:" + str(nonce))
        return {"statusCode": 200, "body": json.dumps({"echo": nonce})}
    _record(str(route) + ":" + str(nonce))
    return {"statusCode": 200}
"""

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "plane:data",
    "dp:endpoint",
    "cap:unclassified",
)
def run(ctx) -> None:
    """A WebSocket stage refuses an upgrade sent to its socket under a Host the stage did not
    publish (no 101, $connect integration never runs); the published stage URL connects with
    101. This check varies only the Host; Origin is held constant.
    """
    fn = _create_lambda(ctx)
    api, connect_id = _ws_api(ctx, fn, connect_auth="NONE")
    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    published = urlparse(url)

    # POSITIVE CONTROL first, polled: the published stage URL, its own Host, is retried until it
    # connects, so the refusal below is measured against a stage that already serves.
    tried = []  # one fresh nonce per attempt, so the accepted one is counted alone
    status, sock, head = _wait_upgrade(ctx, lambda: _fresh(url, tried, "published", None))
    good_nonce = tried[-1]
    _close(sock)
    assert status == 101, (
        f"the published stage URL must accept the upgrade with 101, got {status}"
    )

    # NEGATIVE: same socket target and TLS SNI, but a Host header naming an unpublished API.
    labels = published.hostname.split(".", 1)
    bogus = f"0000000000.{labels[1]}" if len(labels) == 2 else f"unpublished.{labels[0]}"
    if published.port:
        bogus = f"{bogus}:{published.port}"
    assert bogus.split(":")[0] != published.hostname, "precondition: the Host must differ"
    cross_nonce = f"cross-{uuid.uuid4().hex}"
    try:
        status, sock, head = _handshake(ctx, _with_nonce(url, cross_nonce), host_header=bogus)
    except OSError as exc:  # a dropped connection is an outcome; it fails the 403 below
        status, sock, head = f"closed ({type(exc).__name__})", None, ""
    _close(sock)
    got_body = _body(head)
    assert (status, got_body) == (403, _REFUSAL_BODY), (
        f"an upgrade under a Host the stage did not publish must be refused with 403 and "
        f"{_REFUSAL_BODY!r}, got {status} {got_body[:120]!r}"
    )
    got = ctx.client("apigatewayv2").get_route(ApiId=api["ApiId"], RouteId=connect_id)
    assert got["RouteKey"] == "$connect", (
        f"GetRoute must read back $connect, got {got['RouteKey']!r}"
    )
    # Read after every refusal has answered: an invocation it caused is already stored.
    hits = _ledger_hits(ctx, fn)
    assert hits.get(f"$connect:{good_nonce}") == 1, (
        f"the accepted upgrade must run $connect exactly once, ledger: {hits!r}"
    )
    assert f"$connect:{cross_nonce}" not in hits, (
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


def _with_nonce(url, nonce):
    p = urlparse(url)
    q = parse_qsl(p.query) + [("nonce", nonce)]
    return p._replace(query=urlencode(q)).geturl()


def _fresh(url, tried, prefix, sign_ctx):
    """A new nonce-tagged stage URL (SigV4-presigned when sign_ctx is given); records the nonce."""
    nonce = f"{prefix}-{uuid.uuid4().hex}"
    tried.append(nonce)
    tagged = _with_nonce(url, nonce)
    return _presign(sign_ctx, tagged) if sign_ctx is not None else tagged


def _frozen_credentials(ctx):
    """The harness's per-run credentials, frozen: ctx.subprocess_env(), never ambient."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "ctx.subprocess_env() carried no credentials to sign with"
    return Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")).get_frozen_credentials()


def _presign(ctx, ws_url, expires=300):
    """ws_url with a SigV4 query presign for execute-api, signed with the caller's credentials.

    The scheme is not part of the SigV4 canonical request, so it is signed as https/http.
    """
    p = urlparse(ws_url)
    http_url = p._replace(scheme="https" if p.scheme == "wss" else "http").geturl()
    creds = _frozen_credentials(ctx)
    req = AWSRequest(method="GET", url=http_url)
    SigV4QueryAuth(creds, "execute-api", ctx.region, expires=expires).add_auth(req)
    return p._replace(query=urlparse(req.url).query).geturl()


def _handshake(ctx, ws_url, host_header=None, timeout_s=20.0):
    """An RFC 6455 upgrade over a stdlib socket -> (status, socket-or-None, response head).

    The socket is returned only on a verified 101; otherwise it is closed here.
    """
    p = urlparse(ws_url)
    use_tls = p.scheme == "wss"
    port = p.port or (443 if use_tls else 80)
    path = (p.path or "/") + (f"?{p.query}" if p.query else "")
    sock = socket.create_connection((p.hostname, port), timeout=timeout_s)
    if use_tls:
        sock = _ssl_context(ctx.http_verify).wrap_socket(sock, server_hostname=p.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    host = host_header or (p.netloc.rsplit("@", 1)[-1])
    request = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(request.encode())
    sock.settimeout(timeout_s)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head = buf.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
    parts = (head.splitlines() or [""])[0].split(" ")
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    if status == 101:
        accept = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()
        assert accept in head, "a 101 must carry the matching Sec-WebSocket-Accept"
        return status, sock, head
    rest = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
    length = 0
    for line in head.splitlines()[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-length" and value.strip().isdigit():
            length = int(value.strip())
    while len(rest) < length:
        chunk = sock.recv(4096)
        if not chunk:
            break
        rest += chunk
    _close(sock)
    return status, None, head + "\r\n\r\n" + rest.decode("utf-8", "replace")


def _body(response):
    """The body of a refused upgrade's response, as _handshake returned it."""
    return response.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in response else ""


def _close(sock):
    if sock is None:
        return
    try:
        sock.sendall(b"\x88\x80" + os.urandom(4))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _wait_upgrade(ctx, make_url, timeout_s=120.0, interval_s=2.0):
    """Attempt a fresh upgrade until one is accepted with 101 -> (status, socket, head).

    The first attempt is immediate; later ones are interval_s apart until timeout_s, so a
    positive control does not rest on one attempt. On a 101 the socket is
    returned open (the caller closes it); at the deadline the last refusal is returned with no
    socket, for the caller's assertion to quote.
    """
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    while True:
        try:
            status, sock, head = _handshake(ctx, make_url())
        except OSError as exc:  # DNS/TLS still settling
            status, sock, head = None, None, f"connection error: {exc}"
        if status == 101 or time.monotonic() + interval_s >= deadline:
            if status != 101 and _budget_spent(ctx):
                raise TimeoutError(
                    "the upgrade reaching 101: "
                    "the run budget ended first; not graded"
                )
            return status, sock, head
        time.sleep(interval_s)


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


def _create_lambda(ctx):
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
        zf.writestr("lambda_function.py", _HANDLER)
    kwargs = {
        "FunctionName": name,
        "Runtime": "python3.12",
        "Role": role["Arn"],
        "Handler": "lambda_function.lambda_handler",
        "Code": {"ZipFile": buf.getvalue()},
        "Timeout": 30,
        "MemorySize": 128,
        "Environment": {"Variables": {"LEDGER": ledger["name"]}},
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
        "headers": {"x-sim2real-nonce": "warmup"},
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


def _ws_api(ctx, fn, connect_auth):
    """A WEBSOCKET API: $connect (connect_auth) and a two-way `echo` route, both Lambda-proxied,
    deployed to stage _STAGE. Returns (CreateApi response, $connect RouteId)."""
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=_name(ctx, "wsapi"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_TAGS,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=api_id))
    uri = (
        f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
        f"{fn['arn']}/invocations"
    )
    integration_id = agw.create_integration(
        ApiId=api_id, IntegrationType="AWS_PROXY", IntegrationUri=uri
    )["IntegrationId"]
    connect_id = agw.create_route(
        ApiId=api_id,
        RouteKey="$connect",
        Target=f"integrations/{integration_id}",
        AuthorizationType=connect_auth,
    )["RouteId"]
    echo_id = agw.create_route(
        ApiId=api_id,
        RouteKey="echo",
        Target=f"integrations/{integration_id}",
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    agw.create_route_response(ApiId=api_id, RouteId=echo_id, RouteResponseKey="$default")
    ctx.client("lambda").add_permission(
        FunctionName=fn["name"],
        StatementId="apigw-invoke",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    deployment_id = agw.create_deployment(ApiId=api_id)["DeploymentId"]
    _poll_until(
        ctx,
        lambda: agw.get_deployment(ApiId=api_id, DeploymentId=deployment_id).get(
            "DeploymentStatus"
        ),
        lambda s: s == "DEPLOYED",
        timeout_s=60.0,
        description="the WebSocket deployment reaching DEPLOYED",
    )
    agw.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=deployment_id, Tags=_TAGS)
    ctx.on_cleanup(lambda: agw.delete_stage(ApiId=api_id, StageName=_STAGE))
    return api, connect_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
