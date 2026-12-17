"""event-api-lambda-authorizer-without-appsync-invoke-permission-rejected."""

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

CHECK = "event-api-lambda-authorizer-without-appsync-invoke-permission-rejected"
GROUP = "event-api-lambda-authorization"
SERVICES = ["appsync", "lambda"]

# Grants every token it is asked about.
_AUTHORIZER = """
def handler(event, context):
    return {"isAuthorized": True, "ttlOverride": 0}
"""

_KEY_MODE = [{"authType": "API_KEY"}]
# AppSync answers a publish whose authorizer it may not invoke with a bare error type, no message.
_NOT_INVOKABLE = {"errors": [{"errorType": "BadRequestException"}]}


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
    role = ctx.unique_name("sim2real-xsvc-evprm-")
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

    name = ctx.unique_name("sim2real-xsvc-evprm-")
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


def _post(ctx, http_host, auth, channel, events):
    """One HTTP publish with the ``auth`` headers: (status, decoded body)."""
    url, route = ctx.endpoint_route(http_host)
    # A just-created API is unknown to some publish hosts for a while; nothing is accepted then.
    for attempt in range(8):
        reply = requests.post(
            url + "/event",
            json={"channel": channel, "events": [json.dumps(e) for e in events]},
            headers={**auth, **route},
            verify=ctx.http_verify,
            timeout=30,
        )
        body = reply.json()
        if (reply.status_code, body) != (404, _API_UNKNOWN) or _budget(ctx) < 90:
            break
        time.sleep(min(2 ** (attempt / 2), 8))
    return reply.status_code, body


def _post_until_accepted(ctx, http_host, auth, channel, events):
    """Publish until the answer is a 200 (a new API, a new permission), bounded."""
    status, body = None, None
    for attempt in range(10):
        status, body = _post(ctx, http_host, auth, channel, events)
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


def _connect(ctx, websocket, realtime_host, http_host, key):
    url, route = ctx.endpoint_route(realtime_host, websocket=True)
    header = json.dumps({"host": http_host, "x-api-key": key}).encode()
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


def _subscribe(ctx, websocket, sock, http_host, key, channel):
    answer = {}
    for _ in range(6):
        sub = str(uuid.uuid4())
        sock.send(
            json.dumps(
                {
                    "type": "subscribe",
                    "id": sub,
                    "channel": channel,
                    "authorization": {"x-api-key": key, "host": http_host},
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


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A Lambda-authorized publish is refused until the function's resource policy lets
    appsync.amazonaws.com invoke it; API key publishes on the same API are delivered throughout.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    import websocket

    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")

    fn_name, fn_arn = _authorizer(ctx, iam, lam)
    api = svc.create_api(
        name=ctx.unique_name("sim2real-xsvc-evprm-"),
        eventConfig={
            "authProviders": [
                {"authType": "API_KEY"},
                {
                    "authType": "AWS_LAMBDA",
                    "lambdaAuthorizerConfig": {
                        "authorizerUri": fn_arn,
                        "authorizerResultTtlInSeconds": 0,
                    },
                },
            ],
            "connectionAuthModes": _KEY_MODE,
            "defaultPublishAuthModes": [{"authType": "API_KEY"}, {"authType": "AWS_LAMBDA"}],
            "defaultSubscribeAuthModes": _KEY_MODE,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api(apiId=api_id), "NotFoundException"))
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    namespace = "prm" + uuid.uuid4().hex[:10]
    svc.create_channel_namespace(apiId=api_id, name=namespace)
    http_host, realtime_host = api["dns"]["HTTP"], api["dns"]["REALTIME"]
    by_key = {"x-api-key": key}
    by_token = {"Authorization": "token-" + uuid.uuid4().hex}

    status, body = _post_until_accepted(ctx, http_host, by_key, f"/{namespace}/warm", ["warm"])
    assert status == 200, f"an API key publish was answered HTTP {status}: {body!r}"

    channel = f"/{namespace}/feed"
    sock = _connect(ctx, websocket, realtime_host, http_host, key)
    sub = _subscribe(ctx, websocket, sock, http_host, key, channel)
    for _ in range(10):
        started = time.monotonic()
        _post(ctx, http_host, by_key, channel, ["probe"])
        if "probe" in _received(websocket, sock, sub, 4):
            break
    else:
        raise AssertionError("no API key publish reached the subscriber")
    latency = time.monotonic() - started

    # The function carries no resource policy, so nothing lets AppSync invoke it.
    try:
        policy = lam.get_policy(FunctionName=fn_name)
    except ClientError as exc:
        policy = exc.response["Error"]["Code"]
    assert policy == "ResourceNotFoundException", f"the function already had a policy: {policy!r}"

    status, body = _post(ctx, http_host, by_token, channel, ["without-permission"])
    assert (status, body) == (400, _NOT_INVOKABLE), (
        f"a Lambda-authorized publish without invoke permission was answered HTTP {status}: "
        f"{body!r}"
    )
    status, body = _post(ctx, http_host, by_key, channel, ["control"])
    assert status == 200, f"an API key publish beside it was answered HTTP {status}: {body!r}"
    got = _received(websocket, sock, sub, max(10.0, 3 * latency))
    late = [p for p in got if p != "probe"]
    assert late == ["control"], (
        f"the subscriber received {late!r}; expected only the API key control event"
    )

    lam.add_permission(
        FunctionName=fn_name,
        StatementId="appsync-event-api",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["apiArn"],
    )
    status, body = _post_until_accepted(ctx, http_host, by_token, channel, ["with-permission"])
    assert status == 200 and len(body.get("successful") or []) == 1, (
        f"the same Lambda-authorized publish after add_permission was answered HTTP {status}: "
        f"{body!r}"
    )
    got = []
    end = time.monotonic() + 60
    while "with-permission" not in got and time.monotonic() < end:
        got.extend(p for p in _received(websocket, sock, sub, 3) if p != "probe")
    assert "with-permission" in got and "without-permission" not in got, (
        f"after the grant the subscriber received {got!r}; expected the granted event only"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
