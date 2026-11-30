"""list-channel-namespaces-item-matches-get-and-handler-filters-publish."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-namespaces-item-matches-get-and-handler-filters-publish"
GROUP = "event-api"
SERVICES = ["appsync"]

_HANDLER = """
export function onPublish(ctx) {
  return ctx.events.map((ev) =>
    ev.payload.keep ? ev : { id: ev.id, error: "event withheld by namespace handler" });
}
"""

_IAM = [{"authType": "AWS_IAM"}]


def _ignore_missing(undo, *gone_codes):
    """Cleanup callable for ``undo``; only the listed not-found codes are swallowed."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _publish(ctx, http_host, channel, events):
    """SigV4-signed HTTP publish of ``events`` to ``channel``; return (status, decoded body)."""
    env = ctx.subprocess_env()
    akid = env.get("AWS_ACCESS_KEY_ID")
    assert akid, "ctx.subprocess_env() has no access key to sign the Event API publish with"
    creds = Credentials(akid, env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    data = json.dumps({"channel": channel, "events": [json.dumps(e) for e in events]}).encode()
    url = ctx.endpoint_url(http_host) + "/event"
    req_to_sign = AWSRequest(method="POST", url=url, data=data,
                             headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req_to_sign)
    req = urllib.request.Request(url, data=data, method="POST", headers=dict(req_to_sign.headers))
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _namespaces(appsync, api_id):
    """ListChannelNamespaces across every page, keyed by namespace name."""
    out, token = {}, None
    while True:
        kwargs = {"apiId": api_id, **({"nextToken": token} if token else {})}
        page = appsync.list_channel_namespaces(**kwargs)
        out.update({ns["name"]: ns for ns in page["channelNamespaces"]})
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c3", "concern:representation", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A namespace's onPublish handler accepts kept events and fails withheld ones on HTTP publish,
    and its ListChannelNamespaces summary agrees with GetChannelNamespace on every member it carries.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-nslist-"),
        eventConfig={"authProviders": _IAM, "connectionAuthModes": _IAM,
                     "defaultPublishAuthModes": _IAM, "defaultSubscribeAuthModes": _IAM},
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_ignore_missing(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    ns_name = "orders"
    created = appsync.create_channel_namespace(
        apiId=api_id, name=ns_name, publishAuthModes=_IAM, subscribeAuthModes=_IAM,
        codeHandlers=_HANDLER, tags={"sim2real": CHECK},
    )["channelNamespace"]

    http_host = api["dns"]["HTTP"]
    events = [{"keep": True, "item": "pear"}, {"keep": False, "item": "fig"}]
    answer = None
    for attempt in range(8):
        answer = _publish(ctx, http_host, f"/{ns_name}/stall", events)
        assert answer[0] < 500, f"the publish answered a server error: {answer!r}"
        if answer[0] == 200:
            break
        time.sleep(min(2 ** attempt, 10))
    status, body = answer
    assert status == 200, f"publishing to the new namespace answered {answer!r}"
    ok = body.get("successful")
    failed = body.get("failed")
    assert isinstance(ok, list) and [e["index"] for e in ok] == [0], (
        f"expected only the kept event (index 0) to succeed, got {body!r}")
    assert isinstance(failed, list) and [e["index"] for e in failed] == [1], (
        f"expected only the withheld event (index 1) to fail, got {body!r}")
    assert failed[0].get("message") == "event withheld by namespace handler", (
        f"the failed event carries {failed[0]!r}, expected the handler's error text")

    listed = {}
    for attempt in range(8):
        listed = _namespaces(appsync, api_id)
        if ns_name in listed:
            break
        time.sleep(min(2 ** attempt, 10))
    assert ns_name in listed, f"ListChannelNamespaces never showed the namespace; saw {sorted(listed)!r}"
    item = listed[ns_name]
    single = appsync.get_channel_namespace(apiId=api_id, name=ns_name)["channelNamespace"]
    # The list entry is a summary: it omits the handler and auth-mode members.
    detail_only = {"codeHandlers", "handlerConfigs", "publishAuthModes", "subscribeAuthModes"}
    assert set(item) == set(single) - detail_only, (
        f"the list entry carries {sorted(item)!r}; GetChannelNamespace carries {sorted(single)!r}")
    differing = sorted(k for k in item if item[k] != single[k])
    assert differing == [], (
        f"list and get disagree on {differing!r}: list={ {k: item[k] for k in differing}!r} "
        f"get={ {k: single[k] for k in differing}!r}")
    assert single["codeHandlers"] == _HANDLER, "GetChannelNamespace does not return the handler code"
    assert single["publishAuthModes"] == _IAM and single["subscribeAuthModes"] == _IAM, (
        f"auth modes read back as {single['publishAuthModes']!r}/{single['subscribeAuthModes']!r}")
    assert single["tags"] == {"sim2real": CHECK}, f"tags read back as {single.get('tags')!r}"
    assert single["channelNamespaceArn"] == created["channelNamespaceArn"], (
        "GetChannelNamespace returned a different ARN than the create")
    assert single["apiId"] == api_id, "GetChannelNamespace names a different apiId than the create"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
