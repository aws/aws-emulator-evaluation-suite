"""event-api-direct-lambda-on-publish-rewrites-and-filters-broadcast."""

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

CHECK = "event-api-direct-lambda-on-publish-rewrites-and-filters-broadcast"
GROUP = "event-api-lambda"
SERVICES = ["appsync", "lambda"]

_AUTH = [{"authType": "API_KEY"}]

# The function keeps only events whose payload asks to be kept, and rewrites each kept one from
# what the invocation context carried: the channel path, the operation and the incoming id.
_PUBLISH_FN = """
def handler(event, context):
    info = event.get("info") or {}
    path = (info.get("channel") or {}).get("path")
    outgoing = []
    for item in event.get("events") or []:
        body = item.get("payload") or {}
        if not body.get("keep"):
            continue
        outgoing.append({
            "id": item["id"],
            "payload": {
                "tag": body.get("tag"),
                "seq": body.get("seq"),
                "shout": str(body.get("word", "")).upper(),
                "seen_path": path,
                "seen_op": info.get("operation"),
                "seen_id": item["id"],
            },
        })
    return {"events": outgoing}
"""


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
        zf.writestr("main.py", source)
    return buf.getvalue()


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _new_role(ctx, iam, principal: str, label: str) -> tuple[str, str]:
    role = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    return role, arn


def _make_function(ctx, lam, role_arn: str) -> str:
    """Create the function, retrying only while its new execution role is not yet assumable."""
    name = ctx.unique_name("sim2real-xsvc-evpub-")[:64]
    deadline = time.monotonic() + _bounded(ctx, 90.0)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="main.handler",
                Code={"ZipFile": _package(_PUBLISH_FN)},
                Timeout=10,
                MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() > deadline
            ):
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45}
    )
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _publish(ctx, host: str, key: str, channel: str, payloads: list[dict]):
    url = ctx.endpoint_url(host) + "/event"
    body = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]}).encode()
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _next_message(ws, wanted, budget_s: float) -> dict:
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


def _subscribe(ctx, dns: dict, key: str, channel: str):
    import websocket

    header = {"host": dns["HTTP"], "x-api-key": key}
    encoded = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    sslopt = (
        {"cert_reqs": ssl.CERT_NONE}
        if verify is False
        else ({"ca_certs": verify} if isinstance(verify, str) else {})
    )
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    ws = None
    for attempt in range(8):
        # a brand-new API's realtime host may refuse connections until it serves
        try:
            ws = websocket.create_connection(
                url,
                subprotocols=["aws-appsync-event-ws", f"header-{encoded}"],
                sslopt=sslopt,
                timeout=30,
            )
            ws.send(json.dumps({"type": "connection_init"}))
            _next_message(ws, lambda m: m.get("type") == "connection_ack", 30)
            break
        except (OSError, websocket.WebSocketException) as exc:
            if ws is not None:
                ws.close()
            ws = None
            if attempt == 7:
                raise AssertionError(f"realtime endpoint never completed a handshake: {exc!r}")
            time.sleep(min(2**attempt, 8))
    sub = str(uuid.uuid4())
    ws.send(
        json.dumps({"type": "subscribe", "id": sub, "channel": channel, "authorization": header})
    )
    reply = _next_message(ws, lambda m: m.get("id") == sub, 30)
    assert reply.get("type") == "subscribe_success", f"subscribe was answered with {reply!r}"
    return ws


def _collect(ws, window_s: float) -> list[dict]:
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
            got.extend(json.loads(e) for e in (raw if isinstance(raw, list) else [raw]))
    return got


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A channel namespace whose onPublish handler is a direct Lambda integration broadcasts
    exactly the events the function returns, carrying the payloads it rewrote.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/direct-lambda-integrations.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    appsync = ctx.client("appsync")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    _, exec_arn = _new_role(ctx, iam, "lambda.amazonaws.com", "evfn")
    fn_arn = _make_function(ctx, lam, exec_arn)
    ds_role, ds_role_arn = _new_role(ctx, iam, "appsync.amazonaws.com", "evds")
    iam.put_role_policy(
        RoleName=ds_role,
        PolicyName="invoke-publish-fn",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
                ],
            }
        ),
    )

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evlam-")[:50],
        tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": _AUTH,
            "connectionAuthModes": _AUTH,
            "defaultPublishAuthModes": _AUTH,
            "defaultSubscribeAuthModes": _AUTH,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key), "NotFoundException")
    )
    source = "publishfn_" + uuid.uuid4().hex[:10]
    appsync.create_data_source(
        apiId=api_id,
        name=source,
        type="AWS_LAMBDA",
        serviceRoleArn=ds_role_arn,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    ctx.on_cleanup(
        _gone_ok(lambda: appsync.delete_data_source(apiId=api_id, name=source), "NotFoundException")
    )
    space = "relay"
    appsync.create_channel_namespace(
        apiId=api_id,
        name=space,
        tags={"sim2real": CHECK},
        handlerConfigs={
            "onPublish": {
                "behavior": "DIRECT",
                "integration": {
                    "dataSourceName": source,
                    "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"},
                },
            }
        },
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name=space), "NotFoundException"
        )
    )

    host = api["dns"]["HTTP"]
    channel = f"/{space}/lobby"
    ws = _subscribe(ctx, api["dns"], key, channel)
    ctx.on_cleanup(ws.close)

    # Probe until the function's rewrite reaches the subscriber: the data source role and the
    # namespace configuration may take a moment to serve.
    latency = None
    deadline = time.monotonic() + _bounded(ctx, 150.0)
    for n in range(10):
        sent = time.monotonic()
        _publish(ctx, host, key, channel, [{"tag": "probe", "seq": n, "word": "hi", "keep": True}])
        if any(d.get("tag") == "probe" and d.get("shout") == "HI" for d in _collect(ws, 4)):
            latency = time.monotonic() - sent
            break
        if time.monotonic() > deadline:
            break
        time.sleep(min(2**n, 8))
    assert latency is not None, "no probe event rewritten by the function reached the subscriber"
    _collect(ws, 2)

    batch = [
        {"tag": "graded", "seq": 0, "word": "alpha", "keep": True},
        {"tag": "graded", "seq": 1, "word": "bravo", "keep": False},
        {"tag": "graded", "seq": 2, "word": "charlie", "keep": True},
    ]
    status, body = _publish(ctx, host, key, channel, batch)
    assert status == 200, f"publishing the graded batch answered {status!r}: {body!r}"
    reported = sorted(s["index"] for s in body.get("successful") or [])
    assert reported == [0, 1, 2] and body.get("failed") == [], (
        f"the publish response should list every accepted event as successful and none failed; "
        f"got successful indexes {reported!r} and failed {body.get('failed')!r}"
    )
    accepted_ids = {s["index"]: s["identifier"] for s in body["successful"]}

    received: list[dict] = []
    wait_until = time.monotonic() + _bounded(ctx, 60.0)
    while len([r for r in received if r.get("tag") == "graded"]) < 2 and (
        time.monotonic() < wait_until
    ):
        received.extend(_collect(ws, 2))
    received.extend(_collect(ws, max(10.0, 3 * latency)))
    graded = sorted((r for r in received if r.get("tag") == "graded"), key=lambda r: r["seq"])

    assert [r["seq"] for r in graded] == [0, 2], (
        f"the subscriber should receive only the events the function returned (0 and 2); "
        f"got {graded!r}"
    )
    assert [r["shout"] for r in graded] == ["ALPHA", "CHARLIE"], (
        f"the broadcast payloads should be the function's rewrite; got {graded!r}"
    )
    for r in graded:
        assert r["seen_path"] == channel, (
            f"the function should have seen channel path {channel!r}; payload was {r!r}"
        )
        assert r["seen_op"] == "PUBLISH", f"the function saw operation {r['seen_op']!r}"
        assert r["seen_id"] == accepted_ids[r["seq"]], (
            f"the event id handed to the function should be the identifier the publish response "
            f"reported for index {r['seq']}; payload was {r!r}"
        )
        assert "keep" not in r and "word" not in r, (
            f"the subscriber received the published payload rather than the rewrite: {r!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
