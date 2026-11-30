"""event-user-pool-only-subscribe-namespace-rejects-api-key-subscriber."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import uuid

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "event-user-pool-only-subscribe-namespace-rejects-api-key-subscriber"
GROUP = "event-subscribe-authorization"
SERVICES = ["appsync"]


def _quiet_delete(fn, *gone):
    """Teardown that raises unless the error is the resource's own not-found code."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _cap(ctx, most_s):
    """A wait of at most ``most_s`` seconds that leaves a minute for teardown; never under 10 s."""
    left = ctx.time_left()
    return most_s if left is None else max(10.0, min(most_s, left - 60))


def _sslopt(ctx):
    """websocket-client TLS options that follow the target's trust setting."""
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    return {"ca_certs": verify} if isinstance(verify, str) else {}


def _id_token(ctx, idp, labels):
    """A pool, an app client and a confirmed user of this check; returns (pool id, ID token)."""
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-evsub-"), UserPoolTags=labels)
    pool_id = pool["UserPool"]["Id"]
    ctx.on_cleanup(_quiet_delete(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-evsub-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-member-")
    secret = f"Kp7!{uuid.uuid4().hex}Zq"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]
    return pool_id, auth["IdToken"]


def _read(ws, accept, budget_s):
    """The first frame ``accept`` takes within ``budget_s`` seconds."""
    import websocket

    until = time.monotonic() + budget_s
    while True:
        rest = until - time.monotonic()
        if rest <= 0:
            raise AssertionError(f"no expected frame arrived within {budget_s:.0f}s")
        ws.settimeout(max(1.0, rest))
        try:
            frame = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            continue
        if accept(frame):
            return frame


def _connect(ctx, dns, key, sslopt):
    """Open the real-time connection with the API key; retried while a new API propagates."""
    import websocket

    head = base64.urlsafe_b64encode(
        json.dumps({"host": dns["HTTP"], "x-api-key": key}).encode()).decode().rstrip("=")
    url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
    for attempt in range(10):
        ws = websocket.create_connection(
            url, subprotocols=["aws-appsync-event-ws", f"header-{head}"], sslopt=sslopt,
            timeout=30)
        ctx.on_cleanup(ws.close)
        ws.send(json.dumps({"type": "connection_init"}))
        first = _read(ws, lambda f: f.get("type") != "ka", _cap(ctx, 30))
        if first.get("type") == "connection_ack":
            return ws
        ws.close()
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"the real-time connection was not acknowledged: {first!r}")


def _subscribe(ws, sub_id, channel, authorization, budget_s):
    """Send one subscribe and return the frame answering it."""
    ws.send(json.dumps({"type": "subscribe", "id": sub_id, "channel": channel,
                        "authorization": authorization}))
    return _read(ws, lambda f: f.get("id") == sub_id and f.get("type") != "data", budget_s)


def _subscribe_until_live(ctx, ws, prefix, channel, authorization):
    """Subscribe, retrying (bounded) while a namespace created moments ago propagates."""
    for attempt in range(8):
        reply = _subscribe(ws, f"{prefix}{attempt}", channel, authorization, _cap(ctx, 30))
        if reply.get("type") == "subscribe_success":
            return reply["id"]
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"subscribing to {channel!r} never succeeded: {reply!r}")


def _publish(ctx, http_host, key, channel, event):
    """POST one event to the HTTP endpoint with the API key; returns (status, body)."""
    import requests

    resp = requests.post(
        ctx.endpoint_url(http_host) + "/event", verify=ctx.http_verify, timeout=30,
        json={"channel": channel, "events": [json.dumps(event)]}, headers={"x-api-key": key},
    )
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _deliveries(ws, window_s):
    """``(subscription id, payload)`` for every data frame read over ``window_s`` seconds."""
    import websocket

    got = []
    until = time.monotonic() + window_s
    while time.monotonic() < until:
        ws.settimeout(max(0.5, until - time.monotonic()))
        try:
            frame = json.loads(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
        if frame.get("type") == "data":
            raw = frame.get("event")
            for item in raw if isinstance(raw, list) else [raw]:
                got.append((frame.get("id"), json.loads(item) if isinstance(item, str) else item))
    return got


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A namespace whose subscribe mode is only Cognito user pools answers an ID token with
    subscribe_success and an API key with subscribe_error, and only the token's subscription
    receives events; the same API key subscribes to a namespace that allows keys.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/event-api-websocket-protocol.html
    """
    for module in ("websocket", "requests"):
        if importlib.util.find_spec(module) is None:
            raise RequiredToolMissing(module)
    appsync = ctx.client("appsync")
    idp = ctx.client("cognito-idp")
    labels = {"sim2real": CHECK}
    pool_id, token = _id_token(ctx, idp, labels)

    key_mode = {"authType": "API_KEY"}
    pool_mode = {"authType": "AMAZON_COGNITO_USER_POOLS"}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evsub-"), tags=labels,
        eventConfig={
            "authProviders": [
                key_mode,
                {**pool_mode, "cognitoConfig": {"userPoolId": pool_id, "awsRegion": ctx.region}},
            ],
            "connectionAuthModes": [key_mode],
            "defaultPublishAuthModes": [key_mode],
            "defaultSubscribeAuthModes": [key_mode],
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_quiet_delete(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real evsub")["apiKey"]["id"]
    ctx.on_cleanup(_quiet_delete(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                                 "NotFoundException"))
    appsync.create_channel_namespace(
        apiId=api_id, name="members", subscribeAuthModes=[pool_mode],
        publishAuthModes=[key_mode], tags=labels)
    ctx.on_cleanup(_quiet_delete(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="members"),
        "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="lobby", tags=labels)
    ctx.on_cleanup(_quiet_delete(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="lobby"),
        "NotFoundException"))
    modes = appsync.get_channel_namespace(apiId=api_id, name="members")["channelNamespace"]
    assert [m["authType"] for m in modes.get("subscribeAuthModes", [])] == [
        "AMAZON_COGNITO_USER_POOLS"], f"members reads back subscribe modes {modes!r}"

    dns = api["dns"]
    sslopt = _sslopt(ctx)
    ws = _connect(ctx, dns, key, sslopt)
    by_token = {"host": dns["HTTP"], "Authorization": token}
    by_key = {"host": dns["HTTP"], "x-api-key": key}
    room = "/members/room"

    token_sub = _subscribe_until_live(ctx, ws, "token", room, by_token)
    refused = _subscribe(ws, "keyed", room, by_key, _cap(ctx, 30))
    assert refused.get("type") == "subscribe_error", f"the API key subscribe was answered {refused!r}"
    errors = refused.get("errors") or [{}]
    assert errors[0].get("errorType") == "UnauthorizedException", (
        f"the API key subscribe errors were {errors!r}, expected UnauthorizedException first")
    lobby_sub = _subscribe_until_live(ctx, ws, "lobby", "/lobby/room", by_key)

    deliver_s = _cap(ctx, 60)
    started = time.monotonic()
    note = {"memo": f"for-members-{uuid.uuid4().hex[:8]}"}
    status, answer = _publish(ctx, dns["HTTP"], key, room, note)
    assert status == 200 and answer.get("failed") == [], f"publish to members: {status} {answer!r}"
    seen = []
    while not any(s == token_sub and p == note for s, p in seen):
        assert time.monotonic() - started < deliver_s, (
            f"the token subscription never received the event; frames {seen!r}")
        seen.extend(_deliveries(ws, 2.0))
    latency = time.monotonic() - started

    shout = {"memo": f"for-lobby-{uuid.uuid4().hex[:8]}"}
    status, answer = _publish(ctx, dns["HTTP"], key, "/lobby/room", shout)
    assert status == 200 and answer.get("failed") == [], f"publish to lobby: {status} {answer!r}"
    seen.extend(_deliveries(ws, max(10.0, 3 * latency)))
    assert any(s == lobby_sub and p == shout for s, p in seen), (
        f"the API key subscription to lobby never received its event; frames {seen!r}")
    to_refused = [(s, p) for s, p in seen if s == "keyed"]
    assert to_refused == [], f"the refused subscription id received events: {to_refused!r}"
    misrouted = [(s, p) for s, p in seen if (s == token_sub) != (p == note)]
    assert misrouted == [], f"events reached a subscription on another channel: {misrouted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
