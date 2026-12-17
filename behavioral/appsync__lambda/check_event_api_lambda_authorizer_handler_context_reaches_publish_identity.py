"""event-api-lambda-authorizer-handler-context-reaches-publish-identity."""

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

CHECK = "event-api-lambda-authorizer-handler-context-reaches-publish-identity"
GROUP = "event-api-lambda-authorization"
SERVICES = ["appsync", "lambda"]

# Grants any token starting with "grant-" and hands back a flat context keyed on that token.
_AUTHORIZER = """
def handler(event, context):
    token = event.get("authorizationToken") or ""
    if not token.startswith("grant-"):
        return {"isAuthorized": False}
    return {
        "isAuthorized": True,
        "ttlOverride": 0,
        "handlerContext": {"caller": token[6:], "tier": "gold", "note": "a b/c=d"},
    }
"""

# Wraps every published event with the identity context the handler was given.
_ON_PUBLISH = """
export function onPublish(ctx) {
  return ctx.events.map((e) => ({
    id: e.id,
    payload: { sent: e.payload, seen: ctx.identity.handlerContext },
  }));
}
"""

_LAMBDA_MODE = [{"authType": "AWS_LAMBDA"}]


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
    role = ctx.unique_name("sim2real-xsvc-evctx-")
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

    name = ctx.unique_name("sim2real-xsvc-evctx-")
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


def _connect(ctx, websocket, realtime_host, http_host, token):
    url, route = ctx.endpoint_route(realtime_host, websocket=True)
    header = json.dumps({"host": http_host, "Authorization": token}).encode()
    proto = "header-" + base64.urlsafe_b64encode(header).decode().rstrip("=")
    answer = {}
    for _ in range(8):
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
        if answer.get("type") == "connection_ack":
            return sock
        sock.close()
        if _budget(ctx) < 90:
            break
        time.sleep(2)
    raise AssertionError(f"the realtime connection was not acknowledged: {answer!r}")


def _subscribe(ctx, websocket, sock, http_host, token, channel):
    answer = {}
    for _ in range(6):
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
            lambda m, s=sub: m.get("id") == s
            and m.get("type") in ("subscribe_success", "subscribe_error"),
            15,
            websocket.WebSocketTimeoutException,
        )
        if answer.get("type") == "subscribe_success":
            return sub
        time.sleep(2)
    raise AssertionError(f"the subscription was not accepted: {answer!r}")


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The handlerContext a Lambda authorizer returns for a publish is the identity.handlerContext
    the namespace's onPublish handler sees, unchanged and per request, for each publisher's token.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/context-reference.html
    """
    import websocket

    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")

    fn_name, fn_arn = _authorizer(ctx, iam, lam)
    api = svc.create_api(
        name=ctx.unique_name("sim2real-xsvc-evctx-"),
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

    namespace = "ctx" + uuid.uuid4().hex[:10]
    svc.create_channel_namespace(apiId=api_id, name=namespace, codeHandlers=_ON_PUBLISH)
    http_host, realtime_host = api["dns"]["HTTP"], api["dns"]["REALTIME"]

    warm_token = "grant-" + uuid.uuid4().hex
    status, body = _post_until_accepted(
        ctx, http_host, warm_token, f"/{namespace}/warm", [{"k": "warm"}]
    )
    assert status == 200, f"a granted publish was answered HTTP {status}: {body!r}"

    channel = f"/{namespace}/room"
    sub_token = "grant-" + uuid.uuid4().hex
    sock = _connect(ctx, websocket, realtime_host, http_host, sub_token)
    sub = _subscribe(ctx, websocket, sock, http_host, sub_token, channel)

    # A fresh subscription can miss the first broadcasts; probe until one arrives.
    for _ in range(10):
        _post(ctx, http_host, warm_token, channel, [{"k": "probe"}])
        if any(p["sent"] == {"k": "probe"} for p in _received(websocket, sock, sub, 4)):
            break
    else:
        raise AssertionError("no probe publish reached the subscriber")

    callers = [uuid.uuid4().hex, uuid.uuid4().hex]
    for n, caller in enumerate(callers):
        status, body = _post(ctx, http_host, "grant-" + caller, channel, [{"k": "graded", "n": n}])
        assert status == 200 and len(body.get("successful") or []) == 1, (
            f"publish {n} was answered HTTP {status}: {body!r}"
        )

    got = []
    end = time.monotonic() + 60
    while len(got) < 2 and time.monotonic() < end:
        got.extend(p for p in _received(websocket, sock, sub, 3) if p["sent"].get("k") == "graded")
    by_n = {p["sent"]["n"]: p["seen"] for p in got}
    expected = {
        n: {"caller": caller, "tier": "gold", "note": "a b/c=d"} for n, caller in enumerate(callers)
    }
    assert len(got) == 2 and by_n == expected, (
        f"the subscriber saw identity contexts {got!r}; expected each publish to carry its own "
        f"authorizer context {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
