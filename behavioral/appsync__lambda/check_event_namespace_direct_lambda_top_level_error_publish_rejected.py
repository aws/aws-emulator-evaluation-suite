"""event-namespace-direct-lambda-top-level-error-publish-rejected."""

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

CHECK = "event-namespace-direct-lambda-top-level-error-publish-rejected"
GROUP = "event-api-lambda-handler"
SERVICES = ["appsync", "lambda"]

# Answers a batch that carries a veto with a top-level error and nothing else; any other batch
# is returned as it came, marked so a subscriber can tell it passed through the function.
_VETO = "a vetoed event is in this batch"

_FUNCTION_SOURCE = """
def handler(event, context):
    batch = event.get("events") or []
    if any(item["payload"].get("veto") for item in batch):
        return {"error": "a vetoed event is in this batch"}
    return {"events": [{"id": item["id"], "payload": dict(item["payload"], relayed=True)}
                       for item in batch]}
"""

_API_KEY_MODE = [{"authType": "API_KEY"}]


def _time_left(ctx, default: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default`` outside a runner's budget."""
    left = ctx.time_left()
    return default if left is None else left


def _teardown(undo, *not_found):
    """Run ``undo()`` at cleanup; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _zip(source):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("main.py", source)
    return raw.getvalue()


def _role(ctx, iam, service, statements):
    name = ctx.unique_name("sim2real-xsvc-everr-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        doc = {"Version": "2012-10-17", "Statement": statements}
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(
            _teardown(
                lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"
            )
        )
    return arn


def _function(ctx, lam, name, role_arn):
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="main.handler",
                Role=role_arn,
                Code={"ZipFile": _zip(_FUNCTION_SOURCE)},
                Timeout=10,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created execution role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 8))
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )


_API_NOT_FOUND = ("ResourceNotFoundException", "Unable to find the Api.")


def _publish(ctx, http_host, key, channel, payloads):
    """HTTP publish of ``payloads``; an answer that the API is unknown yet is sent again."""
    url, route = ctx.endpoint_route(http_host)
    body = {"channel": channel, "events": [json.dumps(p) for p in payloads]}
    for _ in range(5):
        answer = requests.post(
            url + "/event",
            json=body,
            timeout=30,
            verify=ctx.http_verify,
            headers={"x-api-key": key, **route},
        )
        decoded = answer.json()
        errors = decoded.get("errors") or [{}]
        unknown = (errors[0].get("errorType"), errors[0].get("message")) == _API_NOT_FOUND
        # Nothing is accepted on that answer: the publish front door has not seen the API yet.
        if answer.status_code != 404 or not unknown or _time_left(ctx) < 120:
            break
        time.sleep(2)
    return answer.status_code, decoded


def _ssl_options(ctx):
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _subscriber(ctx, websocket, realtime_host, http_host, key, channel):
    """Open the realtime socket, authorize it with the key and subscribe to ``channel``."""
    url, route = ctx.endpoint_route(realtime_host, websocket=True)
    proof = json.dumps({"host": http_host, "x-api-key": key}).encode()
    proto = "header-" + base64.urlsafe_b64encode(proof).decode().rstrip("=")
    ack = {}
    for _ in range(10):
        sock = websocket.create_connection(
            url + "/event/realtime",
            subprotocols=["aws-appsync-event-ws", proto],
            header=[f"{k}: {v}" for k, v in route.items()],
            sslopt=_ssl_options(ctx),
            timeout=10,
        )
        ctx.on_cleanup(sock.close)
        sock.quiet = websocket.WebSocketTimeoutException
        sock.send(json.dumps({"type": "connection_init"}))
        ack = _next(sock, lambda m: m.get("type") in ("connection_ack", "connection_error"), 15)
        if ack.get("type") == "connection_ack":
            break
        # A just-created API can be unknown to the realtime endpoint for a short while.
        sock.close()
        if _time_left(ctx) < 120:
            break
        time.sleep(2)
    assert ack.get("type") == "connection_ack", f"realtime connection answered {ack!r}"
    done = {}
    for _ in range(6):
        # A namespace created moments ago can refuse a subscribe until it has propagated.
        sub_id = str(uuid.uuid4())
        sock.send(
            json.dumps(
                {
                    "type": "subscribe",
                    "id": sub_id,
                    "channel": channel,
                    "authorization": {"x-api-key": key, "host": http_host},
                }
            )
        )
        done = _next(
            sock,
            lambda m, s=sub_id: (
                m.get("id") == s and m.get("type") in ("subscribe_success", "subscribe_error")
            ),
            15,
        )
        if done.get("type") == "subscribe_success":
            return sock, sub_id
        time.sleep(2)
    raise AssertionError(f"subscribe kept failing, last answer {done!r}")


def _next(sock, wanted, wait_s):
    """The first frame ``wanted`` accepts within ``wait_s`` seconds, or {} when none came."""
    stop = time.monotonic() + wait_s
    while time.monotonic() < stop:
        sock.settimeout(max(0.5, stop - time.monotonic()))
        try:
            frame = sock.recv()
        except sock.quiet:  # a read timeout ends the wait
            return {}
        message = json.loads(frame) if frame else {}
        if wanted(message):
            return message
    return {}


def _drain(sock, sub_id, wait_s):
    """Every event payload delivered to ``sub_id`` over ``wait_s`` seconds, decoded."""
    got = []
    stop = time.monotonic() + wait_s
    while True:
        left = stop - time.monotonic()
        if left <= 0:
            return got
        frame = _next(sock, lambda m: m.get("type") == "data" and m.get("id") == sub_id, left)
        if frame:
            got.append(json.loads(frame["event"]))


def _settle(ctx, sock, sub_id, send_probe, is_probe, streak_needed=3, attempts=10):
    """Publish probes until ``streak_needed`` in a row are accepted and reach the subscriber.

    A new API and namespace reach the publish and broadcast paths at different moments.
    """
    stop = time.monotonic() + max(20.0, _time_left(ctx) - 120.0)
    streak, last = 0, None
    for _ in range(attempts):
        status, last = send_probe()
        arrived = status == 200 and any(is_probe(e) for e in _drain(sock, sub_id, 4))
        streak = streak + 1 if arrived else 0
        if streak >= streak_needed:
            return
        if time.monotonic() >= stop:
            break
    raise AssertionError(
        f"probe events never reached the subscriber {streak_needed} times in a "
        f"row; last publish answer {last!r}"
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A DIRECT Lambda onPublish integration that answers with a top-level error fails the whole
    publish with the function's message and broadcasts none of its events; the same events
    without the veto are accepted and delivered.
    """
    import websocket

    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    svc = ctx.client("appsync")
    fn = ctx.unique_name("sim2real-xsvc-everr-")[:64]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    exec_role = _role(ctx, iam, "lambda.amazonaws.com", [])
    ds_role = _role(
        ctx,
        iam,
        "appsync.amazonaws.com",
        [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": fn_arn}],
    )
    _function(ctx, lam, fn, exec_role)

    modes = {
        "authProviders": _API_KEY_MODE,
        "connectionAuthModes": _API_KEY_MODE,
        "defaultPublishAuthModes": _API_KEY_MODE,
        "defaultSubscribeAuthModes": _API_KEY_MODE,
    }
    api = svc.create_api(
        name=ctx.unique_name("sim2real-xsvc-everr-")[:50],
        eventConfig=modes,
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: svc.delete_api(apiId=api_id), "NotFoundException"))
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    svc.create_data_source(
        apiId=api_id,
        name="gatekeeper",
        type="AWS_LAMBDA",
        serviceRoleArn=ds_role,
        lambdaConfig={"lambdaFunctionArn": fn_arn},
    )
    namespace = "gk" + uuid.uuid4().hex[:10]
    svc.create_channel_namespace(
        apiId=api_id,
        name=namespace,
        handlerConfigs={
            "onPublish": {
                "behavior": "DIRECT",
                "integration": {
                    "dataSourceName": "gatekeeper",
                    "lambdaConfig": {"invokeType": "REQUEST_RESPONSE"},
                },
            }
        },
    )
    http_host, realtime_host = api["dns"]["HTTP"], api["dns"]["REALTIME"]

    channel = f"/{namespace}/hall"
    sock, sub_id = _subscriber(ctx, websocket, realtime_host, http_host, key, channel)
    _settle(
        ctx,
        sock,
        sub_id,
        lambda: _publish(ctx, http_host, key, channel, [{"n": 0}]),
        lambda e: e.get("n") == 0,
    )

    status, vetoed = _publish(ctx, http_host, key, channel, [{"n": 1, "veto": True}, {"n": 2}])
    assert status == 403, f"the vetoed publish answered HTTP {status}: {vetoed!r}"
    errors = vetoed.get("errors") or [{}]
    assert len(errors) == 1, f"the vetoed publish carried {len(errors)} errors: {vetoed!r}"
    got_error = (errors[0].get("errorType"), errors[0].get("message"))
    assert got_error == ("CustomErrorException", _VETO), (
        f"the vetoed publish answered {got_error!r}, expected the function's own error text"
    )

    started = time.monotonic()
    status, accepted = _publish(ctx, http_host, key, channel, [{"n": 1}, {"n": 2}])
    assert status == 200, f"the publish without a veto answered HTTP {status}: {accepted!r}"
    assert [e["index"] for e in accepted["successful"]] == [0, 1] and accepted["failed"] == [], (
        f"the publish without a veto answered {accepted!r}, expected both indexes accepted"
    )

    got = []
    while len(got) < 2 and time.monotonic() - started < 60:
        got.extend(e for e in _drain(sock, sub_id, 2) if e.get("n") != 0)
    latency = time.monotonic() - started
    got.extend(e for e in _drain(sock, sub_id, max(10.0, 3 * latency)) if e.get("n") != 0)
    expected = [{"n": 1, "relayed": True}, {"n": 2, "relayed": True}]
    assert sorted(map(json.dumps, got)) == sorted(map(json.dumps, expected)), (
        f"the subscriber received {got!r}, expected only the accepted batch {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
