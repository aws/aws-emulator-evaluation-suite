"""event-namespace-direct-lambda-publish-broadcasts-function-events."""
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

CHECK = "event-namespace-direct-lambda-publish-broadcasts-function-events"
GROUP = "event-api"
SERVICES = ["appsync", "lambda"]

_KEY = [{"authType": "API_KEY"}]

# The function replaces each kept payload with one it computes and leaves out the rest.
_PUBLISHER = '''
def handler(event, context):
    out = []
    for item in event.get("events", []):
        body = item.get("payload") or {}
        if body.get("keep"):
            n = int(body["n"])
            out.append({"id": item["id"], "payload": {"n": n, "square": n * n, "by": "fn"}})
    return {"events": out}
'''


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _left(ctx) -> float:
    """Seconds the runner still allows; a generous default outside a runner's budget."""
    left = ctx.time_left()
    return 600.0 if left is None else left


def _clear_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _gone(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, service: str, inline: dict | None) -> str:
    name = ctx.unique_name("sim2real-xsvc-evfn-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, name), "NoSuchEntity"))
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="invoke", PolicyDocument=json.dumps(inline))
    return arn


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, name: str, role_arn: str) -> str:
    """Create the function, retrying while the new execution role is not yet assumable."""
    deadline = time.monotonic() + max(20.0, min(90.0, _left(ctx) - 150))
    attempt = 0
    while True:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="main.handler",
                Role=role_arn, Code={"ZipFile": _package(_PUBLISHER)}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            attempt += 1
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 8))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _publish(ctx, host: str, key: str, channel: str, payloads: list[dict]):
    """POST ``payloads`` to the channel through the HTTP endpoint; (status, body)."""
    req = urllib.request.Request(
        ctx.endpoint_url(host) + "/event", method="POST",
        data=json.dumps({"channel": channel,
                         "events": [json.dumps(p) for p in payloads]}).encode(),
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _accepted(ctx, host: str, key: str, channel: str, payloads: list[dict]):
    """Publish until accepted: a new API answers 404 on hosts it has not reached yet (bounded)."""
    deadline = time.monotonic() + max(20.0, min(90.0, _left(ctx) - 90))
    status, body = _publish(ctx, host, key, channel, payloads)
    while status == 404 and time.monotonic() < deadline:
        time.sleep(2)
        status, body = _publish(ctx, host, key, channel, payloads)
    assert status == 200, f"the publish answered {status!r} {body!r}"
    return body


def _next(ws, want, budget_s: float) -> dict:
    """The first WebSocket message ``want`` accepts within ``budget_s``."""
    import websocket

    deadline = time.monotonic() + budget_s
    kinds = []
    while time.monotonic() < deadline:
        ws.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if want(msg):
            return msg
        kinds.append(msg.get("type"))
    raise AssertionError(f"no expected WebSocket message within {budget_s}s; saw {kinds!r}")


def _subscribe(ctx, dns: dict, key: str, channel: str):
    """Open the realtime endpoint and subscribe to ``channel`` with the API key."""
    import websocket

    header = {"host": dns["HTTP"], "x-api-key": key}
    proto = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    verify = ctx.http_verify
    sslopt = ({"cert_reqs": ssl.CERT_NONE} if verify is False
              else {"ca_certs": verify} if isinstance(verify, str) else {})
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    ws = None
    for attempt in range(1, 9):
        try:
            ws = websocket.create_connection(
                url, subprotocols=["aws-appsync-event-ws", f"header-{proto}"],
                sslopt=sslopt, timeout=30)
            ws.send(json.dumps({"type": "connection_init"}))
            _next(ws, lambda m: m.get("type") == "connection_ack", 30)
            break
        except (OSError, websocket.WebSocketException) as exc:
            if ws is not None:
                ws.close()
            ws = None
            # a fresh API's realtime host can refuse connections until it serves
            if attempt == 8:
                raise AssertionError(f"the realtime endpoint refused every connection: {exc!r}")
            time.sleep(min(2 ** attempt, 8))
    sid = str(uuid.uuid4())
    ws.send(json.dumps({"type": "subscribe", "id": sid, "channel": channel,
                        "authorization": header}))
    ack = _next(ws, lambda m: m.get("id") == sid, 30)
    assert ack.get("type") == "subscribe_success", f"the subscribe answered {ack!r}"
    return ws


def _received(ws, window_s: float) -> list:
    """Every event payload the subscriber gets within ``window_s``."""
    import websocket

    out: list = []
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        ws.settimeout(max(0.2, deadline - time.monotonic()))
        try:
            msg = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if msg.get("type") == "data":
            raw = msg["event"]
            out.extend(json.loads(e) for e in (raw if isinstance(raw, list) else [raw]))
    return out


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A channel namespace whose onPublish is a DIRECT Lambda integration broadcasts exactly the
    events the function returns: its computed payloads reach a subscriber and dropped ones do not.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/direct-lambda-integrations.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")

    exec_arn = _role(ctx, iam, "lambda.amazonaws.com", None)
    fn = ctx.unique_name("sim2real-xsvc-evfn-")[:64]
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _make_function(ctx, lam, fn, exec_arn)
    ctx.on_cleanup(_gone(lambda: lam.delete_function(FunctionName=fn),
                         "ResourceNotFoundException"))
    ds_role = _role(ctx, iam, "appsync.amazonaws.com", {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": fn_arn}]})

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evfn-")[:50], tags={"sim2real": CHECK},
        eventConfig={"authProviders": _KEY, "connectionAuthModes": _KEY,
                     "defaultPublishAuthModes": _KEY, "defaultSubscribeAuthModes": _KEY},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_gone(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                         "NotFoundException"))

    ds = "computed"
    deadline = time.monotonic() + max(20.0, min(60.0, _left(ctx) - 150))
    attempt = 0
    while True:
        # the new data-source role can take a moment before AppSync may assume it
        try:
            appsync.create_data_source(
                apiId=api_id, name=ds, type="AWS_LAMBDA", serviceRoleArn=ds_role,
                lambdaConfig={"lambdaFunctionArn": fn_arn})
            break
        except ClientError as exc:
            attempt += 1
            if (exc.response["Error"]["Code"] != "BadRequestException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_gone(lambda: appsync.delete_data_source(apiId=api_id, name=ds),
                         "NotFoundException"))

    ns = "squares"
    appsync.create_channel_namespace(
        apiId=api_id, name=ns, tags={"sim2real": CHECK},
        handlerConfigs={"onPublish": {"behavior": "DIRECT", "integration": {
            "dataSourceName": ds, "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"}}}})
    ctx.on_cleanup(_gone(lambda: appsync.delete_channel_namespace(apiId=api_id, name=ns),
                         "NotFoundException"))
    read = appsync.get_channel_namespace(apiId=api_id, name=ns)["channelNamespace"]
    assert read["handlerConfigs"]["onPublish"]["behavior"] == "DIRECT", (
        f"the namespace reads back {read.get('handlerConfigs')!r}"
    )

    host = api["dns"]["HTTP"]
    channel = f"/{ns}/board"
    # The first publish is the first use of the data-source role's invoke grant; until IAM has
    # propagated it, AppSync answers 502 DependencyFailedException. Bounded attempts.
    status, body = None, None
    for attempt in range(1, 11):
        status, body = _publish(ctx, host, key, channel, [{"n": 1, "keep": True}])
        if status == 200 or status not in (404, 502) or _left(ctx) < 120:
            break
        time.sleep(min(2 ** attempt, 8))
    assert status == 200, f"the first publish never succeeded: {status!r} {body!r}"

    ws = _subscribe(ctx, api["dns"], key, channel)
    ctx.on_cleanup(ws.close)
    got: list = []
    for probe in range(10, 20):
        _accepted(ctx, host, key, channel, [{"n": probe, "keep": True}])
        got = _received(ws, 3)
        if any(g.get("n") == probe for g in got):
            break
    assert any(g.get("by") == "fn" for g in got), (
        f"no probe reached the subscriber through the function: {got!r}"
    )

    batch = [{"n": 3, "keep": True, "tag": "batch"}, {"n": 4, "keep": False, "tag": "batch"},
             {"n": 7, "keep": True, "tag": "batch"}]
    _accepted(ctx, host, key, channel, batch)

    seen: list = []
    deadline = time.monotonic() + max(15.0, min(60.0, _left(ctx) - 60))
    while len([s for s in seen if s.get("n") in (3, 7)]) < 2 and time.monotonic() < deadline:
        seen.extend(_received(ws, 2))
    seen.extend(_received(ws, 10))
    mine = sorted((s for s in seen if s.get("n") in (3, 4, 7)), key=lambda s: s["n"])
    assert mine == [{"n": 3, "square": 9, "by": "fn"}, {"n": 7, "square": 49, "by": "fn"}], (
        f"the subscriber received {mine!r}, expected only the function's payloads for 3 and 7"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
