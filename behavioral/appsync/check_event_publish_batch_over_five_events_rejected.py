"""event-publish-batch-over-five-events-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-batch-over-five-events-rejected"
GROUP = "event-api-publish"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_NAMESPACE = "orders"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    """An Event API publish carries at most five events: five are each accepted with their own
    index, and a request with six is refused whole with BadRequestException.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    appsync = ctx.client("appsync")
    config = {
        "authProviders": _KEY_AUTH,
        "connectionAuthModes": _KEY_AUTH,
        "defaultPublishAuthModes": _KEY_AUTH,
        "defaultSubscribeAuthModes": _KEY_AUTH,
    }
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-behav-batch-"), eventConfig=config,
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
    channel = f"{_NAMESPACE}/batch"

    five = [json.dumps({"seq": n}) for n in range(5)]
    status, body = _send(ctx, host, key_id, channel, five, await_auth=True)
    assert status == 200, f"a five-event publish answered {status}: {body!r}"
    assert body["failed"] == [], f"a five-event publish reported failures: {body!r}"
    indexes = sorted(entry["index"] for entry in body["successful"])
    assert indexes == [0, 1, 2, 3, 4], f"five-event publish acknowledged indexes {indexes!r}"
    ids = [entry["identifier"] for entry in body["successful"]]
    assert all(isinstance(i, str) and _UUID.fullmatch(i) for i in ids), (
        f"an accepted event's identifier is not a lowercase UUID: {body!r}"
    )
    assert len(set(ids)) == 5, f"the five accepted events did not get five identifiers: {body!r}"

    six = [json.dumps({"seq": n}) for n in range(6)]
    status, body = _send(ctx, host, key_id, channel, six)
    assert (status, body) == (400, {"errors": [{
        "errorType": "BadRequestException",
        "message": "Input exceeded 5 event limit",
    }]}), f"a six-event publish answered {status}: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
