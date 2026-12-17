"""on-subscribe-unauthorized-rejects-cognito-user-from-another-users-inbox."""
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

CHECK = "on-subscribe-unauthorized-rejects-cognito-user-from-another-users-inbox"
GROUP = "event-api-user-pools"
SERVICES = ["appsync", "cognito-idp"]

_POOL_MODE = [{"authType": "AMAZON_COGNITO_USER_POOLS"}]

# A user pool user may subscribe only to the inbox channel named after their own username.
_HANDLER = """
import { util } from '@aws-appsync/utils'

export function onSubscribe(ctx) {
  if (ctx.info.channel.path !== `/inbox/${ctx.identity.username}`) {
    util.unauthorized()
  }
}
"""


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
    """A new API and namespace take a moment to serve; retry a bounded number of times."""
    last = None
    for attempt in range(12):
        last = _publish(ctx, http_host, token, channel, events)
        if last[0] == 200:
            return last[1]
        time.sleep(min(2, 0.5 * (attempt + 1)))
    raise AssertionError(f"the publish was never served: {last!r}")


class _Connection:
    """One realtime WebSocket connection authorized by a user pool token."""

    def __init__(self, ctx, dns: dict, token: str):
        import websocket

        self._ws_mod = websocket
        self.header = {"host": dns["HTTP"], "Authorization": token}
        proto = base64.urlsafe_b64encode(json.dumps(self.header).encode()).decode().rstrip("=")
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
                return
            except (OSError, websocket.WebSocketException) as exc:
                self.close()
                if attempt == 5:
                    raise AssertionError(f"the realtime endpoint refused every connection: {exc!r}")
                time.sleep(min(2 ** attempt, 8))

    def subscribe(self, channel: str) -> dict:
        """The frame answering a subscribe to ``channel``, once the API is known to realtime."""
        attempt = 0
        while True:
            sub_id = str(uuid.uuid4())
            self.ws.send(json.dumps({"type": "subscribe", "id": sub_id, "channel": channel,
                                     "authorization": self.header}))
            ack = self._expect(lambda m, i=sub_id: m.get("id") == i, 30)
            kinds = [e.get("errorType") for e in ack.get("errors") or []]
            # a new API can be served over HTTP before its realtime side knows it
            if kinds != ["ResourceNotFoundException"] or attempt == 7:
                return {k: v for k, v in ack.items() if k != "id"}
            time.sleep(min(2 ** attempt, 8))
            attempt += 1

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


def _read_until(conn: _Connection, tag: str, budget_s: float = 60) -> list[dict]:
    """Every event the connection receives until one carrying ``tag`` has arrived."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and not any(e.get("tag") == tag for e in seen):
        seen.extend(conn.collect(2))
    return seen


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onSubscribe handler keyed on the Cognito username refuses a user's subscribe to another
    user's inbox with subscribe_error Unauthorized and delivers that inbox's events only to its
    owner, while the same user's subscribe to their own inbox succeeds and receives.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-evinbox-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-evinbox",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    secret = "Tm4&" + ctx.unique_name("pw")[-16:]
    alice, bruno = ctx.unique_name("alice-"), ctx.unique_name("bruno-")
    tokens = {}
    for user in (alice, bruno):
        idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
        ctx.on_cleanup(_undo(lambda u=user: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                    Permanent=True)
        tokens[user] = _sign_in(idp, pool_id, client_id, user, secret)

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evinbox-")[:50], tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": [{"authType": "AMAZON_COGNITO_USER_POOLS",
                               "cognitoConfig": {"userPoolId": pool_id, "awsRegion": ctx.region}}],
            "connectionAuthModes": _POOL_MODE, "defaultPublishAuthModes": _POOL_MODE,
            "defaultSubscribeAuthModes": _POOL_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="inbox", codeHandlers=_HANDLER,
                                     tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: appsync.delete_channel_namespace(apiId=api_id, name="inbox"),
                         "NotFoundException"))

    http_host = api["dns"]["HTTP"]
    own, foreign = f"/inbox/{alice}", f"/inbox/{bruno}"
    _publish_when_served(ctx, http_host, tokens[alice], own, [{"tag": "warm"}])

    alice_conn = _Connection(ctx, api["dns"], tokens[alice])
    ctx.on_cleanup(alice_conn.close)
    granted = alice_conn.subscribe(own)
    assert granted == {"type": "subscribe_success"}, f"alice's own inbox answered {granted!r}"
    refused = alice_conn.subscribe(foreign)
    errors = refused.get("errors") or []
    assert refused.get("type") == "subscribe_error" and len(errors) == 1, (
        f"alice's subscribe to bruno's inbox answered {refused!r}"
    )
    assert errors[0].get("errorType") == "Unauthorized", (
        f"the refused subscribe carried errorType {errors[0].get('errorType')!r}, expected 'Unauthorized'"
    )
    assert str(errors[0].get("message", "")).startswith("Not authorized"), (
        "the refused subscribe's message does not start with 'Not authorized'"
    )
    bruno_conn = _Connection(ctx, api["dns"], tokens[bruno])
    ctx.on_cleanup(bruno_conn.close)
    owner = bruno_conn.subscribe(foreign)
    assert owner == {"type": "subscribe_success"}, f"bruno's own inbox answered {owner!r}"

    started = time.monotonic()
    _publish_when_served(ctx, http_host, tokens[bruno], foreign, [{"tag": "for-bruno"}])
    got = [e for e in _read_until(bruno_conn, "for-bruno") if e.get("tag") == "for-bruno"]
    latency = time.monotonic() - started
    assert len(got) == 1, f"bruno's inbox delivered {len(got)} event(s) to its owner, expected 1"
    _publish_when_served(ctx, http_host, tokens[alice], own, [{"tag": "for-alice"}])
    # every frame alice's connection receives from bruno's publish onward is checked for a leak
    alice_seen = _read_until(alice_conn, "for-alice")
    mine = [e for e in alice_seen if e.get("tag") == "for-alice"]
    assert len(mine) == 1, f"alice's inbox delivered {len(mine)} event(s) to her, expected 1"
    alice_seen.extend(alice_conn.collect(max(10.0, 3 * latency)))
    leaked = [e for e in alice_seen if e.get("tag") == "for-bruno"]
    assert leaked == [], f"bruno's inbox events reached the refused subscriber: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
