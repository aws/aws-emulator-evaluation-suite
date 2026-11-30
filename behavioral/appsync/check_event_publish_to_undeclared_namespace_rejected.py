"""event-publish-to-undeclared-namespace-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-to-undeclared-namespace-rejected"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]


def _gone_ok(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post_events(ctx, http_host: str, key: str, channel: str, events: list[str]):
    """POST a batch to the Event API's HTTP endpoint; returns (status, decoded body)."""
    url = ctx.endpoint_url(http_host) + "/event"
    data = json.dumps({"channel": channel, "events": events}).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")


def _ready_publish(ctx, http_host: str, key: str, channel: str, events: list[str]):
    """Publish until the new API, key and namespace serve the HTTP endpoint (bounded)."""
    status, body = None, None
    for _ in range(15):
        status, body = _post_events(ctx, http_host, key, channel, events)
        if status == 200:
            return body
        time.sleep(2)
    raise AssertionError(f"publish never succeeded: status={status!r} body={body!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A publish to a channel whose first segment names no channel namespace of the API is
    refused, while the declared namespace accepts it; creating that namespace admits the same call.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    appsync = ctx.client("appsync")
    labels = {"sim2real": CHECK}
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evns-")[:50], tags=labels,
        eventConfig={
            "authProviders": _KEY_AUTH, "connectionAuthModes": _KEY_AUTH,
            "defaultPublishAuthModes": _KEY_AUTH, "defaultSubscribeAuthModes": _KEY_AUTH,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    key = appsync.create_api_key(apiId=api_id, description="sim2real ns key")["apiKey"]["id"]
    ctx.on_cleanup(_gone_ok(lambda: appsync.delete_api_key(apiId=api_id, id=key),
                            "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="declared", tags=labels)
    ctx.on_cleanup(_gone_ok(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="declared"),
        "NotFoundException"))

    http_host = api["dns"]["HTTP"]
    event = [json.dumps({"route": "check"})]
    body = _ready_publish(ctx, http_host, key, "/declared/room", event)
    assert body["failed"] == [] and [s["index"] for s in body["successful"]] == [0], (
        f"the declared namespace did not accept the event: {body!r}"
    )

    status, refused = _post_events(ctx, http_host, key, "/spare/room", event)
    assert (status, refused) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"publishing to an undeclared namespace answered status={status!r} body={refused!r}"
    )
    names = [n["name"] for p in appsync.get_paginator("list_channel_namespaces").paginate(apiId=api_id)
             for n in p["channelNamespaces"]]
    assert names == ["declared"], f"the refused publish changed the namespaces: {names!r}"

    appsync.create_channel_namespace(apiId=api_id, name="spare", tags=labels)
    ctx.on_cleanup(_gone_ok(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="spare"),
        "NotFoundException"))
    admitted = _ready_publish(ctx, http_host, key, "/spare/room", event)
    assert admitted["failed"] == [] and [s["index"] for s in admitted["successful"]] == [0], (
        f"the same publish after creating the namespace answered {admitted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
