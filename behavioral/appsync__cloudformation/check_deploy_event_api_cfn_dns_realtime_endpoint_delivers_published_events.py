"""deploy-event-api-cfn-dns-realtime-endpoint-delivers-published-events."""
from __future__ import annotations

import importlib.util
import base64
import json
import ssl
import time
import urllib.request
import uuid


from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "deploy-event-api-cfn-dns-realtime-endpoint-delivers-published-events"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _wait_stack(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """Poll the stack to a terminal status and return it."""
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack stayed {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    end = _wait_stack(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished {end!r}")


def _template(api_name: str, space: str) -> str:
    api_id = {"Fn::GetAtt": ["Realtime", "ApiId"]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Realtime": {
                "Type": "AWS::AppSync::Api",
                "Properties": {
                    "Name": api_name,
                    "EventConfig": {
                        "AuthProviders": [{"AuthType": "API_KEY"}],
                        "ConnectionAuthModes": [{"AuthType": "API_KEY"}],
                        "DefaultPublishAuthModes": [{"AuthType": "API_KEY"}],
                        "DefaultSubscribeAuthModes": [{"AuthType": "API_KEY"}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": "dns-realtime"}],
                },
            },
            "ClientKey": {"Type": "AWS::AppSync::ApiKey", "Properties": {"ApiId": api_id}},
            "Stream": {
                "Type": "AWS::AppSync::ChannelNamespace",
                "Properties": {"ApiId": api_id, "Name": space},
            },
        },
        "Outputs": {
            "ApiId": {"Value": api_id},
            "RealtimeDomain": {"Value": {"Fn::GetAtt": ["Realtime", "Dns.Realtime"]}},
            "HttpDomain": {"Value": {"Fn::GetAtt": ["Realtime", "Dns.Http"]}},
            "Key": {"Value": {"Fn::GetAtt": ["ClientKey", "ApiKey"]}},
        },
    })


def _auth_protocol(fields: dict) -> str:
    """The ``header-<base64url JSON>`` subprotocol carrying the connection's authorization."""
    raw = base64.urlsafe_b64encode(json.dumps(fields).encode()).decode()
    return "header-" + raw.rstrip("=")


def _sslopt(verify) -> dict:
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _next_frame(ws, kinds: set[str], budget_s: float) -> dict:
    """Read frames, skipping keep-alives, until one whose type is in ``kinds``; raise on any other."""
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        frame = json.loads(ws.recv())
        if frame.get("type") == "ka":
            continue
        assert frame.get("type") in kinds, f"expected a frame of type {sorted(kinds)}, got {frame!r}"
        return frame
    raise AssertionError(f"no {sorted(kinds)} frame within {budget_s:.0f}s")


def _https_context(verify) -> ssl.SSLContext:
    """The TLS context http.client builds by default, verifying with ``ctx.http_verify``."""
    if verify is False:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context(cafile=verify if isinstance(verify, str) and verify else None)
    context.set_alpn_protocols(["http/1.1"])
    if context.post_handshake_auth is not None:
        context.post_handshake_auth = True
    return context


def _http_publish(url: str, key: str, channel: str, payloads: list, verify) -> dict:
    body = json.dumps({"channel": channel, "events": [json.dumps(p) for p in payloads]}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    with urllib.request.urlopen(req, timeout=30, context=_https_context(verify)) as resp:
        assert resp.status == 200, f"HTTP publish answered {resp.status}"
        return json.loads(resp.read())


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:deploy", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The host a stack reads through Fn::GetAtt Dns.Realtime is the Event API's WebSocket endpoint:
    a subscriber connected there receives, in a data frame, each event published over HTTP.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-api.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import websocket
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack_name = ctx.unique_name("sim2real-xsvc-evrt-")
    api_name = ctx.unique_name("sim2real-xsvc-evrt-api-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(api_name, "ticker"),
        Tags=[{"Key": "sim2real", "Value": "dns-realtime"}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    status = _wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create finished {status!r}, expected CREATE_COMPLETE"

    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    dns = appsync.get_api(apiId=out["ApiId"])["api"]["dns"]
    assert out["RealtimeDomain"] == dns["REALTIME"], (
        f"Fn::GetAtt Dns.Realtime gave {out['RealtimeDomain']!r}, GetApi dns.REALTIME is "
        f"{dns.get('REALTIME')!r}"
    )
    assert out["RealtimeDomain"] != out["HttpDomain"], (
        f"Dns.Realtime and Dns.Http are the same host {out['RealtimeDomain']!r}"
    )

    auth = {"host": out["HttpDomain"], "x-api-key": out["Key"]}
    ws_url = ctx.endpoint_url(out["RealtimeDomain"], websocket=True) + "/event/realtime"
    ws = websocket.create_connection(
        ws_url, subprotocols=["aws-appsync-event-ws", _auth_protocol(auth)],
        sslopt=_sslopt(ctx.http_verify), timeout=30,
    )
    ctx.on_cleanup(ws.close)
    ws.send(json.dumps({"type": "connection_init"}))
    ack = _next_frame(ws, {"connection_ack"}, 30)
    assert ack.get("connectionTimeoutMs") == 300000, f"connection_ack was {ack!r}"

    sub_id = uuid.uuid4().hex
    ws.send(json.dumps({
        "type": "subscribe", "id": sub_id, "channel": "/ticker/prices", "authorization": auth,
    }))
    ok = _next_frame(ws, {"subscribe_success"}, 30)
    assert ok.get("id") == sub_id, f"subscribe_success named id {ok.get('id')!r}, sent {sub_id!r}"

    marks = [uuid.uuid4().hex, uuid.uuid4().hex]
    publish_url = ctx.endpoint_url(out["HttpDomain"]) + "/event"
    sent = _http_publish(publish_url, out["Key"], "ticker/prices",
                         [{"mark": m} for m in marks], ctx.http_verify)
    assert sorted(s["index"] for s in sent.get("successful", [])) == [0, 1], (
        f"HTTP publish did not accept both events: {sent!r}"
    )

    received = []
    while len(received) < len(marks):
        frame = _next_frame(ws, {"data"}, 60)
        assert frame.get("id") == sub_id, f"data frame for id {frame.get('id')!r}, expected {sub_id!r}"
        received.append(json.loads(frame["event"])["mark"])
    assert sorted(received) == sorted(marks), (
        f"subscriber received marks {received!r}, published {marks!r}"
    )

    ws.send(json.dumps({"type": "unsubscribe", "id": sub_id}))
    bye = _next_frame(ws, {"unsubscribe_success"}, 30)
    assert bye.get("id") == sub_id, f"unsubscribe_success was {bye!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
