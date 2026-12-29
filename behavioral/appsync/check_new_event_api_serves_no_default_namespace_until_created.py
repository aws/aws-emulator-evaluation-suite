"""new-event-api-serves-no-default-namespace-until-created."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-event-api-serves-no-default-namespace-until-created"
GROUP = "event-api"
SERVICES = ["appsync"]

_KEY_MODE = [{"authType": "API_KEY"}]
_CHANNEL = "/default/lobby"
_NO_NAMESPACE = (401, {"errors": [{"errorType": "UnauthorizedException"}]})
_NOT_SERVING = (404, {"errors": [{"errorType": "ResourceNotFoundException",
                                  "message": "Unable to find the Api."}]})


def _served(status, body) -> bool:
    """False while a new API is not yet served (no answer, or its not-found answer)."""
    return status is not None and (status, body) != _NOT_SERVING


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the refused ``call``; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _publish(ctx, host: str, key: str, payload: str):
    """POST one event to ``_CHANNEL``; (status, parsed body), status None when nothing answered."""
    request = urllib.request.Request(
        ctx.endpoint_url(host) + "/event",
        data=json.dumps({"channel": _CHANNEL, "events": [payload]}).encode(),
        method="POST",
        headers={"content-type": "application/json", "x-api-key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=20, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null")
    except OSError:
        return None, None


def _publish_until(ctx, host: str, key: str, payload: str, done):
    """Publish until ``done(status, body)``; a new API, key or namespace takes a moment to serve."""
    deadline = time.monotonic() + min(90.0, (ctx.time_left() or 900.0) - 30.0)
    while True:
        status, body = _publish(ctx, host, key, payload)
        if done(status, body):
            return status, body
        if time.monotonic() > deadline:
            raise AssertionError(f"publish to {_CHANNEL} ended at status={status!r} body={body!r}")
        time.sleep(2)


def _namespaces(ctx, appsync, api_id: str, want: list[str]) -> list[str]:
    """Poll ListChannelNamespaces until its names equal ``want``; raise when they never do."""
    deadline = time.monotonic() + min(60.0, (ctx.time_left() or 900.0) - 30.0)
    while True:
        pages = appsync.get_paginator("list_channel_namespaces").paginate(apiId=api_id)
        names = sorted(n["name"] for p in pages for n in p["channelNamespaces"])
        if names == want or time.monotonic() > deadline:
            return names
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An Event API made through CreateApi holds no channel namespace, so a publish to /default/*
    is refused with UnauthorizedException; creating a namespace named default admits that publish.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    appsync = ctx.client("appsync")
    labels = {"check": CHECK}
    api = appsync.create_api(
        name=ctx.unique_name(), tags=labels,
        eventConfig={
            "authProviders": _KEY_MODE, "connectionAuthModes": _KEY_MODE,
            "defaultPublishAuthModes": _KEY_MODE, "defaultSubscribeAuthModes": _KEY_MODE,
        },
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda a=api_id: appsync.delete_api(apiId=a), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]+", api_id), f"CreateApi apiId has the wrong shape: {api_id!r}"
    arn_form = rf"arn:aws[a-z-]*:appsync:{re.escape(ctx.region)}:{ctx.account}:apis/[a-z0-9]+"
    assert re.fullmatch(arn_form, api["apiArn"]) and api["apiArn"].rsplit("/", 1)[1] == api_id, (
        f"CreateApi apiArn is not this API's ARN: {api['apiArn']!r}"
    )
    host = api["dns"]["HTTP"]
    assert isinstance(host, str) and re.fullmatch(r"[A-Za-z0-9.:-]+", host), (
        f"the HTTP endpoint is not a bare host name: {host!r}"
    )
    key = appsync.create_api_key(apiId=api_id, description="publish key")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id, k=key: appsync.delete_api_key(apiId=a, id=k),
                             "NotFoundException"))
    assert re.fullmatch(r"da2-[a-z0-9]+", key), f"CreateApiKey id has the wrong shape: {key!r}"

    listed = _namespaces(ctx, appsync, api_id, [])
    assert listed == [], f"a new Event API already lists channel namespaces {listed!r}"
    code, message = _refusal(lambda: appsync.get_channel_namespace(apiId=api_id, name="default"))
    assert (code, message) == ("NotFoundException", "Channel namespace not found."), (
        f"reading namespace default on a new API answered {code!r} {message!r}"
    )

    status, refused = _publish_until(ctx, host, key, json.dumps({"seq": 1}), _served)
    assert (status, refused) == _NO_NAMESPACE, (
        f"publish to {_CHANNEL} with no namespace answered status={status!r} body={refused!r}"
    )

    appsync.create_channel_namespace(apiId=api_id, name="default", tags=labels)
    ctx.on_cleanup(_teardown(
        lambda a=api_id: appsync.delete_channel_namespace(apiId=a, name="default"),
        "NotFoundException"))
    listed = _namespaces(ctx, appsync, api_id, ["default"])
    assert listed == ["default"], f"ListChannelNamespaces shows {listed!r}, not ['default']"

    status, admitted = _publish_until(
        ctx, host, key, json.dumps({"seq": 2}), lambda s, b: s == 200)
    assert admitted["failed"] == [] and [e["index"] for e in admitted["successful"]] == [0], (
        f"the publish after creating namespace default answered {admitted!r}"
    )

    # The same key that just published is refused again once the namespace is gone.
    appsync.delete_channel_namespace(apiId=api_id, name="default")
    status, again = _publish_until(
        ctx, host, key, json.dumps({"seq": 3}), lambda s, b: (s, b) == _NO_NAMESPACE)
    assert (status, again) == _NO_NAMESPACE, f"publish after the delete answered {status!r} {again!r}"
    listed = _namespaces(ctx, appsync, api_id, [])
    assert listed == [], f"after the delete ListChannelNamespaces shows {listed!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
