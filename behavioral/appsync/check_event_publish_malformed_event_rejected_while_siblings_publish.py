"""event-publish-malformed-event-rejected-while-siblings-publish."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-malformed-event-rejected-while-siblings-publish"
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
    """A batch holding one event that is not JSON text answers 200 with that entry alone in
    `failed` as InvalidEventException, while its valid siblings are acknowledged in `successful`.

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
        name=ctx.unique_name("sim2real-behav-part-"), eventConfig=config,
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
    channel = f"{_NAMESPACE}/mixed"

    events = [json.dumps({"item": "first"}), "{item: unquoted}", json.dumps([1, 2, 3])]
    status, body = _send(ctx, host, key_id, channel, events, await_auth=True)
    assert status == 200, f"a batch with one malformed event answered {status}: {body!r}"
    accepted = sorted(e["index"] for e in body["successful"])
    assert accepted == [0, 2], f"accepted indexes were {accepted!r}, expected [0, 2]"
    failed = [{k: v for k, v in e.items() if k != "identifier"} for e in body["failed"]]
    assert failed == [{
        "code": "InvalidEventException",
        "index": 1,
        "message": "Event should be a valid JSON string.",
    }], f"the malformed entry was reported as {body['failed']!r}"
    ids = [e["identifier"] for e in body["successful"] + body["failed"]]
    assert all(isinstance(i, str) and _UUID.fullmatch(i) for i in ids), (
        f"an entry's identifier is not a lowercase UUID: {body!r}"
    )
    assert len(set(ids)) == 3, f"the three entries did not get three identifiers: {body!r}"

    repaired = [events[0], json.dumps({"item": "quoted"}), events[2]]
    status, body = _send(ctx, host, key_id, channel, repaired, await_auth=True)
    assert status == 200 and body["failed"] == [], (
        f"the same batch with its middle event repaired still failed: {status} {body!r}"
    )
    assert sorted(e["index"] for e in body["successful"]) == [0, 1, 2], (
        f"the repaired batch acknowledged {body['successful']!r}, expected indexes 0, 1 and 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
