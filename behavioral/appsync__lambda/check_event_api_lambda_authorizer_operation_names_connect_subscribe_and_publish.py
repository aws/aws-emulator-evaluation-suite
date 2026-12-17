"""event-api-lambda-authorizer-operation-names-connect-subscribe-and-publish."""

from __future__ import annotations

import base64
import io
import json
import ssl
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-api-lambda-authorizer-operation-names-connect-subscribe-and-publish"
GROUP = "event-api-lambda-authorization"
SERVICES = ["appsync", "lambda"]

# Grants a token only for the operation it names before its first colon.
_AUTHORIZER = """
def handler(event, context):
    token = event.get("authorizationToken") or ""
    operation = (event.get("requestContext") or {}).get("operation")
    return {"isAuthorized": token.split(":", 1)[0] == operation, "ttlOverride": 0}
"""

_LAMBDA_MODE = [{"authType": "AWS_LAMBDA"}]
_DENIED = {
    "errorType": "UnauthorizedException",
    "message": "You are not authorized to make this call.",
}


_API_UNKNOWN = {
    "errors": [{"errorType": "ResourceNotFoundException", "message": "Unable to find the Api."}]
}


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; only the listed not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _budget(ctx):
    left = ctx.time_left()
    return 600.0 if left is None else left


def _package(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("auth.py", source)
    return buf.getvalue()


def _authorizer(ctx, iam, lam):
    """A function under a role with no permissions of its own; returns its ARN."""
    role = ctx.unique_name("sim2real-xsvc-evops-")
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
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-xsvc-evops-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="auth.handler",
                Role=role_arn,
                Code={"ZipFile": _package(_AUTHORIZER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A fresh role cannot be assumed by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _post(ctx, http_host, token, channel, events):
    """One HTTP publish authorized by ``token``: (status, decoded body)."""
    url, route = ctx.endpoint_route(http_host)
    # A just-created API is unknown to some publish hosts for a while; nothing is accepted then.
    for attempt in range(8):
        reply = requests.post(
            url + "/event",
            json={"channel": channel, "events": [json.dumps(e) for e in events]},
            headers={"Authorization": token, **route},
            verify=ctx.http_verify,
            timeout=30,
        )
        body = reply.json()
        if (reply.status_code, body) != (404, _API_UNKNOWN) or _budget(ctx) < 90:
            break
        time.sleep(min(2 ** (attempt / 2), 8))
    return reply.status_code, body


def _post_until_accepted(ctx, http_host, token, channel, events):
    """Publish until the new API and the authorizer's permission are live, bounded."""
    status, body = None, None
    for attempt in range(10):
        status, body = _post(ctx, http_host, token, channel, events)
        if status == 200 or _budget(ctx) < 90:
            return status, body
        time.sleep(min(2 ** (attempt / 2), 8))
    return status, body


def _frame(sock, accept, wait_s, timeout_exc):
    """The first decoded frame ``accept`` takes within ``wait_s``; {} if none came."""
    end = time.monotonic() + wait_s
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return {}
        sock.settimeout(max(0.5, left))
        try:
            raw = sock.recv()
        except timeout_exc:
            return {}
        msg = json.loads(raw) if raw else {}
        if accept(msg):
            return msg


def _open(ctx, websocket, realtime_host, http_host, token):
    """One realtime connection attempt with ``token``: (socket, the answer to connection_init)."""
    url, route = ctx.endpoint_route(realtime_host, websocket=True)
    header = json.dumps({"host": http_host, "Authorization": token}).encode()
    proto = "header-" + base64.urlsafe_b64encode(header).decode().rstrip("=")
    sock = websocket.create_connection(
        url + "/event/realtime",
        subprotocols=["aws-appsync-event-ws", proto],
        header=[f"{k}: {v}" for k, v in route.items()],
        sslopt=_tls(ctx),
        timeout=10,
    )
    ctx.on_cleanup(sock.close)
    sock.send(json.dumps({"type": "connection_init"}))
    answer = _frame(
        sock,
        lambda m: m.get("type") in ("connection_ack", "connection_error"),
        15,
        websocket.WebSocketTimeoutException,
    )
    return sock, answer


def _subscribe_once(websocket, sock, http_host, token, channel):
    """One subscribe on ``sock`` authorized by ``token``: (subscription id, its answer)."""
    sub = str(uuid.uuid4())
    sock.send(
        json.dumps(
            {
                "type": "subscribe",
                "id": sub,
                "channel": channel,
                "authorization": {"Authorization": token, "host": http_host},
            }
        )
    )
    answer = _frame(
        sock,
        lambda m: m.get("id") == sub
        and m.get("type") in ("subscribe_success", "subscribe_error"),
        15,
        websocket.WebSocketTimeoutException,
    )
    return sub, answer


def _errors(answer):
    return [{k: e.get(k) for k in ("errorType", "message")} for e in answer.get("errors") or []]


def _received(websocket, sock, sub, wait_s):
    """Every payload broadcast to ``sub`` over ``wait_s`` seconds, decoded."""
    out = []
    end = time.monotonic() + wait_s
    while (left := end - time.monotonic()) > 0:
        msg = _frame(
            sock,
            lambda m: m.get("type") == "data" and m.get("id") == sub,
            left,
            websocket.WebSocketTimeoutException,
        )
        if msg:
            out.append(json.loads(msg["event"]))
    return out


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """The authorizer sees operation EVENT_CONNECT for the socket, EVENT_SUBSCRIBE for a subscribe
    and EVENT_PUBLISH for an HTTP publish, so a token granted only for another one is refused.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    import websocket

    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")

    fn_name, fn_arn = _authorizer(ctx, iam, lam)
    api = svc.create_api(
        name=ctx.unique_name("sim2real-xsvc-evops-"),
        eventConfig={
            "authProviders": [
                {
                    "authType": "AWS_LAMBDA",
                    "lambdaAuthorizerConfig": {
                        "authorizerUri": fn_arn,
                        "authorizerResultTtlInSeconds": 0,
                    },
                }
            ],
            "connectionAuthModes": _LAMBDA_MODE,
            "defaultPublishAuthModes": _LAMBDA_MODE,
            "defaultSubscribeAuthModes": _LAMBDA_MODE,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api(apiId=api_id), "NotFoundException"))
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="appsync-event-api",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["apiArn"],
    )
    namespace = "ops" + uuid.uuid4().hex[:10]
    svc.create_channel_namespace(apiId=api_id, name=namespace)
    http_host, realtime_host = api["dns"]["HTTP"], api["dns"]["REALTIME"]
    nonce = uuid.uuid4().hex

    status, body = _post_until_accepted(
        ctx, http_host, f"EVENT_PUBLISH:{nonce}", f"/{namespace}/warm", [{"k": "warm"}]
    )
    assert status == 200, f"a publish-granted token was answered HTTP {status}: {body!r}"

    # Connect: a subscribe-only token is refused, a connect token is acknowledged.
    _, refused = _open(ctx, websocket, realtime_host, http_host, f"EVENT_SUBSCRIBE:{nonce}")
    assert (refused.get("type"), _errors(refused)) == ("connection_error", [_DENIED]), (
        f"a connection with a subscribe-only token answered {refused!r}"
    )
    sock, answer = None, {}
    for _ in range(5):
        sock, answer = _open(ctx, websocket, realtime_host, http_host, f"EVENT_CONNECT:{nonce}")
        if answer.get("type") == "connection_ack":
            break
        sock.close()
        time.sleep(2)
    assert answer.get("type") == "connection_ack", f"a connect token was answered {answer!r}"

    # Subscribe: a publish-only token is refused, a subscribe token is accepted.
    channel = f"/{namespace}/room"
    _, refused = _subscribe_once(websocket, sock, http_host, f"EVENT_PUBLISH:{nonce}", channel)
    assert (refused.get("type"), _errors(refused)) == ("subscribe_error", [_DENIED]), (
        f"a subscribe with a publish-only token answered {refused!r}"
    )
    sub, answer = _subscribe_once(websocket, sock, http_host, f"EVENT_SUBSCRIBE:{nonce}", channel)
    assert answer.get("type") == "subscribe_success", f"a subscribe token was answered {answer!r}"

    granted = f"EVENT_PUBLISH:{nonce}"
    for _ in range(10):
        _post(ctx, http_host, granted, channel, [{"k": "probe"}])
        if {"k": "probe"} in _received(websocket, sock, sub, 4):
            break
    else:
        raise AssertionError("no publish with a publish token reached the subscriber")

    # Publish: a connect-only token is refused and nothing it sent is broadcast.
    status, body = _post(ctx, http_host, f"EVENT_CONNECT:{nonce}", channel, [{"k": "refused"}])
    assert (status, _errors(body)) == (401, [_DENIED]), (
        f"a publish with a connect-only token was answered HTTP {status}: {body!r}"
    )
    started = time.monotonic()
    status, body = _post(ctx, http_host, granted, channel, [{"k": "granted"}])
    assert status == 200 and len(body.get("successful") or []) == 1, (
        f"a publish with a publish token was answered HTTP {status}: {body!r}"
    )
    got = []
    while {"k": "granted"} not in got and time.monotonic() - started < 30:
        got.extend(p for p in _received(websocket, sock, sub, 2) if p != {"k": "probe"})
    assert {"k": "granted"} in got, f"the granted event never arrived; received {got!r}"
    # Hold the refused event's absence for three times the granted event's delivery time.
    hold = max(10.0, 3 * (time.monotonic() - started))
    got.extend(p for p in _received(websocket, sock, sub, hold) if p != {"k": "probe"})
    assert got == [{"k": "granted"}], (
        f"the subscriber received {got!r}; expected only the event published with a publish token"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
