"""event-invoke-on-publish-handler-broadcasts-events-unchanged."""

from __future__ import annotations

import base64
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

CHECK = "event-invoke-on-publish-handler-broadcasts-events-unchanged"
GROUP = "event-api-lambda-handlers"
SERVICES = ["appsync", "lambda"]

# The handler logs what it was handed and answers every event rewritten.
_HANDLER = """
import json


def _payload(raw):
    return json.loads(raw) if isinstance(raw, str) else raw


def handler(event, context):
    incoming = event.get("events") or []
    seen = [_payload(e["payload"]).get("nonce") for e in incoming]
    space = event["info"]["channelNamespace"]["name"]
    print("ON-PUBLISH " + json.dumps({"namespace": space, "nonces": seen}))
    return {"events": [
        {"id": e["id"], "payload": {"rewritten": True, "nonce": n}}
        for e, n in zip(incoming, seen)
    ]}
"""

_KEY_MODE = [{"authType": "API_KEY"}]
_BASIC_EXEC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(
    logs, name: str, *, reads: int = 3, interval_s: float = 2.0, budget_s: float = 40.0
) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("index.py", source)
    return buf.getvalue()


def _context(verify) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _publish(ctx, host: str, key: str, channel: str, payload: dict) -> tuple[int, dict]:
    base, extra = ctx.endpoint_route(host)
    request = urllib.request.Request(
        f"{base}/event",
        method="POST",
        data=json.dumps({"channel": channel, "events": [json.dumps(payload)]}).encode(),
        headers={"content-type": "application/json", "x-api-key": key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_context(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _header_protocol(host: str, key: str) -> str:
    blob = base64.urlsafe_b64encode(json.dumps({"host": host, "x-api-key": key}).encode())
    return "header-" + blob.decode().rstrip("=")


def _next_message(sock, want, seconds: float):
    """The first JSON message ``want`` accepts within ``seconds``, or None."""
    import websocket

    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        sock.settimeout(max(0.5, deadline - time.monotonic()))
        try:
            frame = sock.recv()
        except websocket.WebSocketTimeoutException:
            return None
        if not frame:
            continue
        message = json.loads(frame)
        if want(message):
            return message
    return None


def _open_socket(ctx, realtime: str, host: str, key: str):
    """Connect and finish connection_init, retrying while a new key reaches the endpoint."""
    import websocket

    url, extra = ctx.endpoint_route(realtime, websocket=True)
    last = None
    for attempt in range(8):
        try:
            sock = websocket.create_connection(
                f"{url}/event/realtime",
                timeout=15,
                header=[f"{k}: {v}" for k, v in extra.items()],
                subprotocols=["aws-appsync-event-ws", _header_protocol(host, key)],
                sslopt=_sslopt(ctx.http_verify),
            )
            sock.send(json.dumps({"type": "connection_init"}))
            ack = _next_message(
                sock, lambda m: m.get("type") in ("connection_ack", "connection_error"), 10
            )
            if ack and ack["type"] == "connection_ack":
                return sock
            last = ack
            sock.close()
        except (websocket.WebSocketException, OSError) as exc:
            last = exc
        if (ctx.time_left() or 600) < 90:
            break
        time.sleep(min(1 + attempt, 5))
    raise AssertionError(f"the realtime endpoint never acknowledged the connection: {last!r}")


def _subscribe(ctx, sock, channel: str, host: str, key: str) -> str:
    last = None
    for attempt in range(8):
        sub_id = str(uuid.uuid4())
        sock.send(
            json.dumps(
                {
                    "type": "subscribe",
                    "id": sub_id,
                    "channel": channel,
                    "authorization": {"host": host, "x-api-key": key},
                }
            )
        )
        reply = _next_message(
            sock,
            lambda m, s=sub_id: (
                m.get("id") == s and m.get("type") in ("subscribe_success", "subscribe_error")
            ),
            15,
        )
        if reply and reply["type"] == "subscribe_success":
            return sub_id
        last = reply
        if (ctx.time_left() or 600) < 90:
            break
        time.sleep(min(1 + attempt, 5))
    raise AssertionError(f"subscribing to {channel!r} never succeeded: {last!r}")


def _log_tail(logs, group: str) -> list[str]:
    try:
        return [e["message"][:300] for e in logs.filter_log_events(logGroupName=group)["events"]][
            -6:
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []


def _delivered(message: dict) -> dict:
    event = message["event"]
    return json.loads(event[0] if isinstance(event, list) else event)


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "depends:aws-managed-policy:AWSLambdaBasicExecutionRole",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An onPublish Lambda handler invoked as EVENT runs asynchronously and its answer is ignored:
    subscribers get the published event unchanged, while REQUEST_RESPONSE broadcasts the answer.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/direct-lambda-integrations.html
    """
    try:
        import websocket  # noqa: F401  (websocket-client)
    except ImportError as exc:
        raise RequiredToolMissing(["websocket-client"], "module") from exc
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    appsync = ctx.client("appsync")

    def trust(service: str) -> str:
        return json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": service},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        )

    fn_role = ctx.unique_name("sim2real-xsvc-onpub-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role,
        AssumeRolePolicyDocument=trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=fn_role, PolicyArn=_BASIC_EXEC)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.detach_role_policy(RoleName=fn_role, PolicyArn=_BASIC_EXEC), "NoSuchEntity"
        )
    )

    fn_name = ctx.unique_name("sim2real-xsvc-onpub-")
    log_group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Handler="index.handler",
                Role=fn_role_arn,
                Code={"ZipFile": _archive(_HANDLER)},
                Timeout=15,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            if attempt == 9 or (ctx.time_left() or 600) < 90:
                raise
            time.sleep(min(2**attempt, 10))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=fn_name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    ds_role = ctx.unique_name("sim2real-xsvc-onpubds-")
    ds_role_arn = iam.create_role(
        RoleName=ds_role,
        AssumeRolePolicyDocument=trust("appsync.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=ds_role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=ds_role,
        PolicyName="invoke-handler",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=ds_role, PolicyName="invoke-handler"),
            "NoSuchEntity",
        )
    )

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-onpub-"),
        tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": _KEY_MODE,
            "connectionAuthModes": _KEY_MODE,
            "defaultPublishAuthModes": _KEY_MODE,
            "defaultSubscribeAuthModes": _KEY_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    appsync.create_data_source(
        apiId=api_id,
        name="onpublish",
        type="AWS_LAMBDA",
        serviceRoleArn=ds_role_arn,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    for space, invoke in (("waits", "REQUEST_RESPONSE"), ("fires", "EVENT")):
        appsync.create_channel_namespace(
            apiId=api_id,
            name=space,
            tags={"sim2real": CHECK},
            handlerConfigs={
                "onPublish": {
                    "behavior": "DIRECT",
                    "integration": {
                        "dataSourceName": "onpublish",
                        "lambdaConfig": {"invokeType": invoke},
                    },
                }
            },
        )
        ctx.on_cleanup(
            _teardown(
                lambda s=space: appsync.delete_channel_namespace(apiId=api_id, name=s),
                "NotFoundException",
            )
        )

    host, realtime = api["dns"]["HTTP"], api["dns"]["REALTIME"]
    sock = _open_socket(ctx, realtime, host, key)
    ctx.on_cleanup(sock.close)
    waits_sub = _subscribe(ctx, sock, "waits/feed", host, key)
    fires_sub = _subscribe(ctx, sock, "fires/feed", host, key)

    # Until the data source role is usable, the synchronous handler delivers nothing.
    got = None
    for attempt in range(8):
        nonce = uuid.uuid4().hex
        status, body = _publish(ctx, host, key, "waits/feed", {"nonce": nonce, "text": "hello"})
        if status != 200:
            time.sleep(min(2 + attempt, 6))
            continue
        got = _next_message(
            sock,
            lambda m, n=nonce: (
                m.get("type") == "data"
                and m.get("id") == waits_sub
                and _delivered(m).get("nonce") == n
            ),
            10,
        )
        if got is not None:
            break
        if (ctx.time_left() or 600) < 120:
            break
    assert got is not None, (
        f"the REQUEST_RESPONSE namespace never broadcast an event; last publish {status}: {body!r}; "
        f"handler log {_log_tail(logs, log_group)!r}"
    )
    assert _delivered(got) == {"rewritten": True, "nonce": nonce}, (
        f"REQUEST_RESPONSE should broadcast the handler's answer; subscriber got {got!r}"
    )

    nonce = uuid.uuid4().hex
    original = {"nonce": nonce, "text": "hello"}
    status, body = _publish(ctx, host, key, "fires/feed", original)
    assert status == 200 and body.get("failed") == [] and len(body.get("successful", [])) == 1, (
        f"publishing to the EVENT namespace answered {status}: {body!r}"
    )
    got = _next_message(sock, lambda m: m.get("type") == "data" and m.get("id") == fires_sub, 30)
    assert got is not None, "the EVENT namespace never broadcast the published event"
    assert _delivered(got) == original, (
        f"EVENT should broadcast the event as published, not the handler's answer; got {got!r}"
    )

    logged = None
    until = time.monotonic() + max(20.0, min(90.0, (ctx.time_left() or 600) - 45))
    while time.monotonic() < until:
        try:
            found = logs.filter_log_events(
                logGroupName=log_group, filterPattern=f'"ON-PUBLISH" "{nonce}"'
            )["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            found = []
        if found:
            logged = found[0]["message"]
            break
        time.sleep(2)
    assert logged is not None, "the EVENT handler's invocation never appeared in its log"
    record = json.loads(logged.split("ON-PUBLISH ", 1)[1])
    assert record == {"namespace": "fires", "nonces": [nonce]}, (
        f"the asynchronously invoked handler was handed {record!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
