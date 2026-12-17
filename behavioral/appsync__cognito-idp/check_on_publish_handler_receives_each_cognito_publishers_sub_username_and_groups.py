"""on-publish-handler-receives-each-cognito-publishers-sub-username-and-groups."""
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

CHECK = "on-publish-handler-receives-each-cognito-publishers-sub-username-and-groups"
GROUP = "event-api-user-pools"
SERVICES = ["appsync", "cognito-idp"]

_POOL_MODE = [{"authType": "AMAZON_COGNITO_USER_POOLS"}]

# Each broadcast event carries the identity the handler saw for its publisher.
_HANDLER = """
export function onPublish(ctx) {
  const who = {
    sub: ctx.identity.sub,
    username: ctx.identity.username,
    groups: ctx.identity.groups,
    issuer: ctx.identity.issuer,
  }
  return ctx.events.map((e) => ({ id: e.id, payload: { ...e.payload, who } }))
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


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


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


def _attribute(idp, pool_id: str, user: str, name: str) -> str:
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserAttributes"]
    found = [a["Value"] for a in attrs if a["Name"] == name]
    assert len(found) == 1, f"AdminGetUser returned {len(found)} {name!r} attribute(s)"
    return found[0]


def _stamped(sub: _Subscriber, tag: str, budget_s: float = 60) -> dict:
    """The one broadcast event carrying ``tag``."""
    seen: list[dict] = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline and not any(e.get("tag") == tag for e in seen):
        seen.extend(sub.collect(2))
    mine = [e for e in seen if e.get("tag") == tag]
    assert len(mine) == 1, f"the subscriber received {len(mine)} {tag!r} event(s)"
    return mine[0]


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onPublish handler's ctx.identity is the publishing user pool user: its sub equals the
    user's sub attribute, its username and groups are the user's own, and its issuer is the
    token's iss, separately for each of two users publishing to one channel.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-evwho-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-evwho",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    for group in ("auditors", "editors"):
        idp.create_group(UserPoolId=pool_id, GroupName=group)
        ctx.on_cleanup(_undo(lambda g=group: idp.delete_group(UserPoolId=pool_id, GroupName=g),
                             "ResourceNotFoundException"))

    secret = "Rw5%" + ctx.unique_name("pw")[-16:]
    memberships = {ctx.unique_name("ana-"): ["auditors", "editors"],
                   ctx.unique_name("ben-"): ["auditors"]}
    tokens = {}
    for user, groups in memberships.items():
        idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
        ctx.on_cleanup(_undo(lambda u=user: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                    Permanent=True)
        for group in groups:
            idp.admin_add_user_to_group(UserPoolId=pool_id, Username=user, GroupName=group)
        tokens[user] = _sign_in(idp, pool_id, client_id, user, secret)

    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evwho-")[:50], tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": [{"authType": "AMAZON_COGNITO_USER_POOLS",
                               "cognitoConfig": {"userPoolId": pool_id, "awsRegion": ctx.region}}],
            "connectionAuthModes": _POOL_MODE, "defaultPublishAuthModes": _POOL_MODE,
            "defaultSubscribeAuthModes": _POOL_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="audit", codeHandlers=_HANDLER,
                                     tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: appsync.delete_channel_namespace(apiId=api_id, name="audit"),
                         "NotFoundException"))

    http_host, channel = api["dns"]["HTTP"], "/audit/trail"
    first = next(iter(tokens))
    _publish_when_served(ctx, http_host, tokens[first], channel, [{"tag": "warm", "seq": 0}])
    sub = _Subscriber(ctx, api["dns"], tokens[first], channel)
    ctx.on_cleanup(sub.close)

    for n, (user, groups) in enumerate(memberships.items()):
        tag = f"from-{n}"
        answer = _publish_when_served(ctx, http_host, tokens[user], channel, [{"tag": tag}])
        assert [s["index"] for s in answer["successful"]] == [0], (
            f"publisher {n}'s publish answered {answer!r}"
        )
        who = _stamped(sub, tag)["who"]
        claims = _claims(tokens[user])
        sub_attr = _attribute(idp, pool_id, user, "sub")
        assert who["sub"] == sub_attr == claims["sub"], (
            f"publisher {n}: the handler's sub does not equal the user's sub attribute "
            f"(equal to the token's: {who['sub'] == claims['sub']!r})"
        )
        assert who["username"] == user, f"publisher {n}: the handler saw another username"
        assert sorted(who["groups"] or []) == groups, (
            f"publisher {n}: the handler saw groups {who['groups']!r}, expected {groups!r}"
        )
        assert who["issuer"] == claims["iss"], (
            f"publisher {n}: the handler's issuer is not the token's iss claim"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
