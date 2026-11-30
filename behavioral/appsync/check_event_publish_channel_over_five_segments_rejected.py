"""event-publish-channel-over-five-segments-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-channel-over-five-segments-rejected"
GROUP = "event-api-publish"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_NAMESPACE = "orders"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify) -> ssl.SSLContext:
    """An SSL context honouring the target's ``http_verify`` (a bool or a CA bundle path)."""
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    context = ssl.create_default_context()
    if verify is False:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _post(ctx, host: str, api_key: str, channel: str, events: list[str]) -> tuple[int, dict]:
    """POST one publish request to the Event API's HTTP endpoint; returns (status, parsed body)."""
    base, extra = ctx.endpoint_route(host)
    payload = json.dumps({"channel": channel, "events": events}).encode("utf-8")
    request = urllib.request.Request(
        f"{base}/event", data=payload, method="POST",
        headers={"content-type": "application/json", "x-api-key": api_key, **extra},
    )
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _send(ctx, host, api_key, channel, events, *, await_auth: bool = False) -> tuple[int, dict]:
    """Publish, retrying while the new API is not yet served everywhere (404), and with
    ``await_auth`` while a new key or auth setting has not reached the endpoint (401)."""
    waiting = {404, 401} if await_auth else {404}
    for _ in range(25):
        status, body = _post(ctx, host, api_key, channel, events)
        if status not in waiting:
            return status, body
        time.sleep(2)
    raise AssertionError(f"the Event API endpoint still answered {status} after 25 tries: {body!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A publish channel holds at most five segments, the namespace included: a five-segment
    channel is accepted and a six-segment one is refused with BadRequestException.

    Reference: https://docs.aws.amazon.com/general/latest/gr/appsync.html
    """
    appsync = ctx.client("appsync")
    config = {
        "authProviders": _KEY_AUTH,
        "connectionAuthModes": _KEY_AUTH,
        "defaultPublishAuthModes": _KEY_AUTH,
        "defaultSubscribeAuthModes": _KEY_AUTH,
    }
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-behav-seg-"), eventConfig=config,
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id),
                             "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name=_NAMESPACE, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=_NAMESPACE),
        "NotFoundException"))

    host = api["dns"]["HTTP"]
    event = [json.dumps({"route": "depth"})]

    deepest = f"{_NAMESPACE}/region/store/aisle/shelf"
    status, body = _send(ctx, host, key_id, deepest, event, await_auth=True)
    assert status == 200, f"publishing to the five-segment {deepest!r} answered {status}: {body!r}"
    assert body["failed"] == [], f"the five-segment publish reported failures: {body!r}"
    assert [e["index"] for e in body["successful"]] == [0], (
        f"the five-segment publish acknowledged {body['successful']!r}, expected index 0 only"
    )

    too_deep = f"{deepest}/bin"
    status, body = _send(ctx, host, key_id, too_deep, event)
    assert (status, body) == (400, {"errors": [{
        "errorType": "BadRequestException",
        "message": "Invalid Channel Format",
    }]}), f"publishing to the six-segment {too_deep!r} answered {status}: {body!r}"

    status, body = _send(ctx, host, key_id, f"/{too_deep}", event)
    assert (status, body) == (400, {"errors": [{
        "errorType": "BadRequestException",
        "message": "Invalid Channel Format",
    }]}), f"a leading slash let the six-segment channel through: {status} {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
