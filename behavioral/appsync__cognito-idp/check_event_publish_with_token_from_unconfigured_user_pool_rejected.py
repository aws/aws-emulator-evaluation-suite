"""event-publish-with-token-from-unconfigured-user-pool-rejected."""
from __future__ import annotations

import base64
import importlib.util
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "event-publish-with-token-from-unconfigured-user-pool-rejected"
GROUP = "event-api-user-pools"
SERVICES = ["appsync", "cognito-idp"]

_POOL_MODE = [{"authType": "AMAZON_COGNITO_USER_POOLS"}]
# The refusal carries an error type and no message.
_UNAUTHORIZED = (401, {"errors": [{"errorType": "UnauthorizedException"}]})


def _undo(fn, *gone: str):
    """Run one delete; only the resource's own not-found codes count as already deleted."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _sign_in(idp, pool_id: str, client_id: str, user: str, password: str) -> str:
    """The ID token a password sign-in issues for ``user``."""
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )
    return out["AuthenticationResult"]["IdToken"]


def _publish(ctx, http_host: str, token: str, channel: str, events: list[dict]):
    """(status, parsed body) of one HTTP publish authorized by a user pool token."""
    payload = json.dumps({"channel": channel, "events": [json.dumps(e) for e in events]})
    request = urllib.request.Request(
        ctx.endpoint_url(http_host) + "/event", data=payload.encode(), method="POST",
        headers={"content-type": "application/json", "authorization": token},
    )
    tls = _ssl_context(ctx.http_verify)
    try:
        with urllib.request.urlopen(request, timeout=30, context=tls) as answer:
            return answer.status, json.loads(answer.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _publish_when_served(ctx, http_host: str, token: str, channel: str, events: list[dict]):
    """A new API, namespace or auth provider takes a moment to serve; bounded retries."""
    last = None
    for attempt in range(20):
        last = _publish(ctx, http_host, token, channel, events)
        if last[0] == 200:
            return last[1]
        time.sleep(min(2, 0.5 * (attempt + 1)))
    raise AssertionError(f"the publish was never served: {last!r}")


class _Subscriber:
    """One WebSocket subscription to a channel, authorized by a user pool token."""

    def __init__(self, ctx, dns: dict, token: str, channel: str):
        import websocket

        self._ws_mod = websocket
        header = {"host": dns["HTTP"], "Authorization": token}
        proto = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
        verify = ctx.http_verify
        if verify is False:
            sslopt = {"cert_reqs": ssl.CERT_NONE}
        elif isinstance(verify, str):
            sslopt = {"ca_certs": verify}
        else:
            sslopt = {}
        url = ctx.endpoint_url(dns["REALTIME"], websocket=True) + "/event/realtime"
        self.ws = None
        for attempt in range(6):
            try:
                self.ws = websocket.create_connection(
                    url, subprotocols=["aws-appsync-event-ws", f"header-{proto}"],
                    sslopt=sslopt, timeout=30,
                )
                self.ws.send(json.dumps({"type": "connection_init"}))
                self._expect(lambda m: m.get("type") == "connection_ack", 30)
                break
            except (OSError, websocket.WebSocketException) as exc:
                self.close()
                if attempt == 5:
                    raise AssertionError(f"the realtime endpoint refused every connection: {exc!r}")
                time.sleep(min(2 ** attempt, 8))
        for attempt in range(8):
            sub_id = str(uuid.uuid4())
            self.ws.send(json.dumps(
                {"type": "subscribe", "id": sub_id, "channel": channel, "authorization": header}
            ))
            ack = self._expect(lambda m, i=sub_id: m.get("id") == i, 30)
            if ack.get("type") == "subscribe_success":
                return
            # a new API can be served over HTTP before its realtime side knows it
            kinds = [e.get("errorType") for e in ack.get("errors") or []]
            if kinds != ["ResourceNotFoundException"] or attempt == 7:
                raise AssertionError(f"the subscribe answered {ack!r}")
            time.sleep(min(2 ** attempt, 8))

    def _expect(self, match, budget_s: float) -> dict:
        deadline = time.monotonic() + budget_s
        kinds = []
        while time.monotonic() < deadline:
            self.ws.settimeout(max(0.5, deadline - time.monotonic()))
            try:
                frame = json.loads(self.ws.recv())
            except self._ws_mod.WebSocketTimeoutException:
                break
            if match(frame):
                return frame
            kinds.append(frame.get("type"))
        raise AssertionError(f"no expected frame within {budget_s}s; got types {kinds!r}")

    def collect(self, seconds: float) -> list[dict]:
        """Every event payload that arrives within ``seconds``."""
        events: list[dict] = []
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.ws.settimeout(max(0.2, deadline - time.monotonic()))
            try:
                frame = json.loads(self.ws.recv())
            except self._ws_mod.WebSocketTimeoutException:
                break
            if frame.get("type") == "data":
                raw = frame["event"]
                events.extend(json.loads(e) for e in (raw if isinstance(raw, list) else [raw]))
        return events

    def close(self) -> None:
        if self.ws is not None:
            self.ws.close()
            self.ws = None


def _gather(sub: _Subscriber, tag: str, want: int, budget_s: float = 60) -> list[int]:
    """Sequence numbers of the ``tag`` events received, once ``want`` arrived or the budget ends."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        seen.extend(sub.collect(2))
        if len([e for e in seen if e.get("tag") == tag]) >= want:
            break
    return sorted(e["seq"] for e in seen if e.get("tag") == tag)


def _pool_with_user(ctx, idp, label: str):
    """A user pool with one app client and one confirmed user: (pool id, provider, ID token)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-xsvc-{label}-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=f"sim2real-{label}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    user, secret = ctx.unique_name(f"{label}-user-"), "Vk3$" + ctx.unique_name("pw")[-16:]
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                         "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    provider = {"authType": "AMAZON_COGNITO_USER_POOLS",
                "cognitoConfig": {"userPoolId": pool_id, "awsRegion": ctx.region}}
    return pool_id, provider, _sign_in(idp, pool_id, client_id, user, secret)


def _event_config(providers: list[dict]) -> dict:
    return {"authProviders": providers, "connectionAuthModes": _POOL_MODE,
            "defaultPublishAuthModes": _POOL_MODE, "defaultSubscribeAuthModes": _POOL_MODE}


@tags("axis:rejection", "cap:c1", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An Event API whose user pool provider names one pool refuses an HTTP publish carrying a
    valid ID token from another pool with 401, and nothing is broadcast; once the API also names
    that pool, the identical publish with the same token is broadcast.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")
    trusted_pool, trusted, trusted_token = _pool_with_user(ctx, idp, "trusted")
    foreign_pool, foreign, foreign_token = _pool_with_user(ctx, idp, "foreign")
    assert trusted_pool != foreign_pool, "both user pools came back with one id"

    api_name = ctx.unique_name("sim2real-xsvc-evpool-")[:50]
    api = appsync.create_api(name=api_name, tags={"sim2real": CHECK},
                             eventConfig=_event_config([trusted]))["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="desk", tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: appsync.delete_channel_namespace(apiId=api_id, name="desk"),
                         "NotFoundException"))

    http_host, channel = api["dns"]["HTTP"], "/desk/updates"
    _publish_when_served(ctx, http_host, trusted_token, channel, [{"tag": "warm", "seq": 0}])
    sub = _Subscriber(ctx, api["dns"], trusted_token, channel)
    ctx.on_cleanup(sub.close)

    started = time.monotonic()
    answer = _publish_when_served(ctx, http_host, trusted_token, channel,
                                  [{"tag": "trusted", "seq": 0}])
    assert [s["index"] for s in answer["successful"]] == [0] and answer["failed"] == [], (
        f"the trusted pool's publish answered {answer!r}"
    )
    got = _gather(sub, "trusted", 1)
    latency = time.monotonic() - started
    assert got == [0], f"the subscriber received trusted events {got!r}, expected [0]"

    batch = [{"tag": "foreign", "seq": 0}]
    refused = _publish(ctx, http_host, foreign_token, channel, batch)
    assert refused == _UNAUTHORIZED, f"the foreign pool's publish answered {refused!r}"
    leaked = [e for e in sub.collect(max(10.0, 3 * latency)) if e.get("tag") == "foreign"]
    assert leaked == [], f"events of the refused publish reached the subscriber: {leaked!r}"

    appsync.update_api(apiId=api_id, name=api_name, eventConfig=_event_config([trusted, foreign]))
    named = {p["cognitoConfig"]["userPoolId"]
             for p in appsync.get_api(apiId=api_id)["api"]["eventConfig"]["authProviders"]}
    assert named == {trusted_pool, foreign_pool}, f"the API names {len(named)} pool(s), expected 2"
    answer = _publish_when_served(ctx, http_host, foreign_token, channel, batch)
    assert [s["index"] for s in answer["successful"]] == [0] and answer["failed"] == [], (
        f"the foreign pool's publish after the update answered {answer!r}"
    )
    got = _gather(sub, "foreign", 1)
    assert got == [0], f"the subscriber received foreign events {got!r}, expected [0]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
