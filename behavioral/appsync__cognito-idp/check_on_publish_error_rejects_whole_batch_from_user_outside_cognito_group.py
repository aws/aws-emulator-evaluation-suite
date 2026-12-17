"""on-publish-error-rejects-whole-batch-from-user-outside-cognito-group."""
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

CHECK = "on-publish-error-rejects-whole-batch-from-user-outside-cognito-group"
GROUP = "event-api-user-pools"
SERVICES = ["appsync", "cognito-idp"]

_GROUP_NAME = "publishers"
_REFUSAL = "publisher is not in the publishers group"
_POOL_MODE = [{"authType": "AMAZON_COGNITO_USER_POOLS"}]

# The whole request is refused unless the Cognito groups of the caller include the group.
_HANDLER = """
import { util } from '@aws-appsync/utils'

export function onPublish(ctx) {
  const groups = ctx.identity.groups || []
  if (!groups.includes('publishers')) {
    util.error('publisher is not in the publishers group')
  }
  return ctx.events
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
    raise AssertionError(f"the member's publish was never served: {last!r}")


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


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An onPublish handler that calls util.error for a Cognito user outside a group refuses the
    whole HTTP publish with 403 and nothing reaches the subscriber; once the user pool adds that
    user to the group, the identical publish with a fresh token is broadcast.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/channel-namespace-handlers.html
    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    if importlib.util.find_spec("websocket") is None:
        raise RequiredToolMissing(["websocket"], "module")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-evgrp-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-events",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    idp.create_group(UserPoolId=pool_id, GroupName=_GROUP_NAME)
    ctx.on_cleanup(_undo(lambda: idp.delete_group(UserPoolId=pool_id, GroupName=_GROUP_NAME),
                         "ResourceNotFoundException"))

    secret = "Zq7!" + ctx.unique_name("pw")[-16:]
    member, outsider = ctx.unique_name("member-"), ctx.unique_name("outsider-")
    for name in (member, outsider):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
        ctx.on_cleanup(_undo(lambda u=name: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret,
                                    Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=member, GroupName=_GROUP_NAME)

    pool_provider = {"authType": "AMAZON_COGNITO_USER_POOLS",
                     "cognitoConfig": {"userPoolId": pool_id, "awsRegion": ctx.region}}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-xsvc-evgrp-")[:50], tags={"sim2real": CHECK},
        eventConfig={
            "authProviders": [pool_provider], "connectionAuthModes": _POOL_MODE,
            "defaultPublishAuthModes": _POOL_MODE, "defaultSubscribeAuthModes": _POOL_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="crew", codeHandlers=_HANDLER,
                                     tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: appsync.delete_channel_namespace(apiId=api_id, name="crew"),
                         "NotFoundException"))

    member_token = _sign_in(idp, pool_id, client_id, member, secret)
    outsider_token = _sign_in(idp, pool_id, client_id, outsider, secret)
    assert "cognito:groups" not in _claims(outsider_token), (
        "the outsider's first token already names a group"
    )
    http_host, channel = api["dns"]["HTTP"], "/crew/board"
    _publish_when_served(ctx, http_host, member_token, channel, [{"tag": "warm", "seq": 0}])
    sub = _Subscriber(ctx, api["dns"], member_token, channel)
    ctx.on_cleanup(sub.close)

    started = time.monotonic()
    answer = _publish_when_served(ctx, http_host, member_token, channel,
                                  [{"tag": "member", "seq": 0}, {"tag": "member", "seq": 1}])
    assert sorted(s["index"] for s in answer["successful"]) == [0, 1] and answer["failed"] == [], (
        f"the member's batch answered {answer!r}"
    )
    got = _gather(sub, "member", 2)
    latency = time.monotonic() - started
    assert got == [0, 1], f"the subscriber received member events {got!r}, expected [0, 1]"

    batch = [{"tag": "outsider", "seq": 0}, {"tag": "outsider", "seq": 1}]
    status, body = _publish(ctx, http_host, outsider_token, channel, batch)
    assert (status, body) == (403, {"errors": [{"errorType": "CustomErrorException",
                                                "message": _REFUSAL}]}), (
        f"the outsider's publish answered status={status!r} body={body!r}"
    )
    leaked = [e for e in sub.collect(max(10.0, 3 * latency)) if e.get("tag") == "outsider"]
    assert leaked == [], f"events of the refused publish reached the subscriber: {leaked!r}"

    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=outsider, GroupName=_GROUP_NAME)
    listed = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=outsider)["Groups"]
    assert [g["GroupName"] for g in listed] == [_GROUP_NAME], (
        f"the outsider's groups are {[g['GroupName'] for g in listed]!r}"
    )
    fresh = _sign_in(idp, pool_id, client_id, outsider, secret)
    assert _claims(fresh).get("cognito:groups") == [_GROUP_NAME], (
        f"the fresh token's groups claim is {_claims(fresh).get('cognito:groups')!r}"
    )
    status, body = _publish(ctx, http_host, fresh, channel, batch)
    assert status == 200 and sorted(s["index"] for s in body["successful"]) == [0, 1], (
        f"the identical publish after joining the group answered status={status!r} body={body!r}"
    )
    got = _gather(sub, "outsider", 2)
    assert got == [0, 1], f"the subscriber received outsider events {got!r}, expected [0, 1]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
