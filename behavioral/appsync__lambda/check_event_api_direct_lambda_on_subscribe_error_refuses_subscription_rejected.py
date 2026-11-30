"""event-api-direct-lambda-on-subscribe-error-refuses-subscription-rejected."""
from __future__ import annotations

import base64
import importlib.util
import io
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-api-direct-lambda-on-subscribe-error-refuses-subscription-rejected"
GROUP = "event-api-lambda"
SERVICES = ["appsync", "lambda"]

_AUTH = [{"authType": "API_KEY"}]

# Subscriptions to any channel whose last segment is "sealed" are refused with an error naming
# the path the function was handed; every other subscription is allowed by returning null.
_SUBSCRIBE_FN = '''
def handler(event, context):
    info = event.get("info") or {}
    path = (info.get("channel") or {}).get("path") or ""
    if info.get("operation") == "SUBSCRIBE" and path.endswith("/sealed"):
        return {"error": "sealed channel " + path}
    return None
'''


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _new_role(ctx, iam, principal: str, label: str) -> tuple[str, str]:
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    return role, arn


def _make_function(ctx, lam, role_arn: str) -> str:
    """Create the gate function, retrying only while its new role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-evgate-")[:64]
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _package(_SUBSCRIBE_FN)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _publish(ctx, host: str, key: str, channel: str, payload: dict):
    url = ctx.endpoint_url(host) + "/event"
    body = json.dumps({"channel": channel, "events": [json.dumps(payload)]}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"content-type": "application/json", "x-api-key": key})
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _await(ws, wanted, budget_s: float) -> dict:
    import websocket
    deadline = time.monotonic() + budget_s
    types = []
    while time.monotonic() < deadline:
        ws.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if wanted(msg):
            return msg
        types.append(msg.get("type"))
    raise AssertionError(f"no expected realtime message within {budget_s}s; got types {types!r}")


def _connect(ctx, dns: dict, key: str):
    import websocket
    header = {"host": dns["HTTP"], "x-api-key": key}
    encoded = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    sslopt = {"cert_reqs": ssl.CERT_NONE} if verify is False else (
        {"ca_certs": verify} if isinstance(verify, str) else {})
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    for attempt in range(8):
        ws = None
        # a brand-new API's realtime host may refuse connections until it serves
        try:
            ws = websocket.create_connection(
                url, subprotocols=["aws-appsync-event-ws", f"header-{encoded}"],
                sslopt=sslopt, timeout=30)
            ws.send(json.dumps({"type": "connection_init"}))
            _await(ws, lambda m: m.get("type") == "connection_ack", 30)
            return ws, header
        except (OSError, websocket.WebSocketException) as exc:
            if ws is not None:
                ws.close()
            if attempt == 7:
                raise AssertionError(f"realtime endpoint never completed a handshake: {exc!r}")
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _subscribe(ws, header: dict, channel: str) -> dict:
    sub = str(uuid.uuid4())
    ws.send(json.dumps({"type": "subscribe", "id": sub, "channel": channel,
                        "authorization": header}))
    reply = _await(ws, lambda m: m.get("id") == sub, 30)
    return {"sub": sub, **reply}


def _deliveries(ws, window_s: float) -> list[dict]:
    """Every data message on the socket over ``window_s``, with its subscription id."""
    import websocket
    got: list[dict] = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        ws.settimeout(max(0.2, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if msg.get("type") == "data":
            raw = msg["event"]
            for e in raw if isinstance(raw, list) else [raw]:
                got.append({"id": msg.get("id"), "event": json.loads(e)})
    return got


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onSubscribe direct Lambda integration that returns an error refuses that subscription,
    and events published to the channel never reach it, while a channel it allows still delivers.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/direct-lambda-integrations.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    _, exec_arn = _new_role(ctx, iam, "lambda.amazonaws.com", "evgatefn")
    fn_arn = _make_function(ctx, lam, exec_arn)
    ds_role, ds_role_arn = _new_role(ctx, iam, "appsync.amazonaws.com", "evgateds")
    iam.put_role_policy(RoleName=ds_role, PolicyName="invoke-gate-fn", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}]}))

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evgate-")[:50], tags={"sim2real": CHECK},
        eventConfig={"authProviders": _AUTH, "connectionAuthModes": _AUTH,
                     "defaultPublishAuthModes": _AUTH, "defaultSubscribeAuthModes": _AUTH},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                            "NotFoundException"))
    source = "gatefn_" + uuid.uuid4().hex[:10]
    appsync.create_data_source(apiId=api_id, name=source, type="AWS_LAMBDA",
                               serviceRoleArn=ds_role_arn,
                               lambdaConfig={"lambdaFunctionArn": fn_arn})
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name=source),
                            "NotFoundException"))
    space = "vault"
    appsync.create_channel_namespace(
        apiId=api_id, name=space, tags={"sim2real": CHECK},
        handlerConfigs={"onSubscribe": {"behavior": "DIRECT", "integration": {
            "dataSourceName": source, "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"}}}},
    )
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_channel_namespace(apiId=api_id, name=space),
                            "NotFoundException"))

    host = api["dns"]["HTTP"]
    open_channel = f"/{space}/open"
    sealed_channel = f"/{space}/sealed"
    ws, header = _connect(ctx, api["dns"], key)
    ctx.on_cleanup(ws.close)

    # Positive control first: the allowed subscription succeeds once the data source role and
    # namespace serve, and delivers a published event.
    allowed = None
    deadline = time.monotonic() + _bounded(ctx, 120.0)
    for attempt in range(10):
        allowed = _subscribe(ws, header, open_channel)
        if allowed.get("type") == "subscribe_success" or time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 8))
    assert allowed and allowed.get("type") == "subscribe_success", (
        f"a subscription the function allows was not accepted: {allowed!r}")

    latency = None
    for n in range(8):
        sent = time.monotonic()
        status, body = _publish(ctx, host, key, open_channel, {"leg": "control", "n": n})
        assert status == 200, f"publish to the open channel answered {status!r}: {body!r}"
        if any(d["id"] == allowed["sub"] for d in _deliveries(ws, 4)):
            latency = time.monotonic() - sent
            break
    assert latency is not None, "the allowed subscription never received a published event"

    refused = _subscribe(ws, header, sealed_channel)
    assert refused.get("type") == "subscribe_error", (
        f"the function returned an error for {sealed_channel!r}, so the subscription must be "
        f"refused; got {refused!r}"
    )
    errors = refused.get("errors")
    assert errors == [{"errorType": "CustomErrorException",
                       "message": f"sealed channel {sealed_channel}"}], (
        f"the refusal should carry the function's error for the sealed path; got {errors!r}"
    )

    status, body = _publish(ctx, host, key, sealed_channel, {"leg": "sealed"})
    assert status == 200, f"publish to the sealed channel answered {status!r}: {body!r}"
    status, body = _publish(ctx, host, key, open_channel, {"leg": "after"})
    assert status == 200, f"publish to the open channel answered {status!r}: {body!r}"

    seen = _deliveries(ws, max(10.0, 3 * latency))
    to_refused = [d for d in seen if d["id"] == refused["sub"]]
    assert to_refused == [], f"events reached the refused subscription: {to_refused!r}"
    sealed_payloads = [d for d in seen if d["event"].get("leg") == "sealed"]
    assert sealed_payloads == [], (
        f"the event published to the sealed channel reached this connection: {sealed_payloads!r}")
    after = [d for d in seen if d["id"] == allowed["sub"] and d["event"].get("leg") == "after"]
    assert len(after) >= 1, (
        f"the allowed subscription stopped delivering after the refusal; saw {seen!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
