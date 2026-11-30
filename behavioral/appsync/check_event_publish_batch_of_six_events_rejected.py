"""event-publish-batch-of-six-events-rejected."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-batch-of-six-events-rejected"
GROUP = "event-publish-limits"
SERVICES = ["appsync"]

_API_KEY_AUTH = [{"authType": "API_KEY"}]
_TAGS = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _post_events(ctx, url: str, api_key: str, channel: str, count: int) -> tuple[int, dict]:
    """POST ``count`` stringified JSON events to ``channel``; return the status and parsed body."""
    events = [json.dumps({"seq": n}) for n in range(count)]
    resp = requests.post(
        url,
        json={"channel": channel, "events": events},
        headers={"x-api-key": api_key},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _publish_when_served(ctx, url: str, api_key: str, channel: str, count: int):
    """Publish ``count`` events, re-sending while a new API or key is unserved."""
    for _ in range(25):
        status, body = _post_events(ctx, url, api_key, channel, count)
        if status not in (401, 404) or ctx.time_left() < 30:
            return status, body
        time.sleep(2)
    return status, body


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """An HTTP publish carries at most five events: five are all accepted, while six are refused
    whole with no event accepted.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/publish-http.html
    """
    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-behav-evbatch-"),
        eventConfig={
            "authProviders": _API_KEY_AUTH,
            "connectionAuthModes": _API_KEY_AUTH,
            "defaultPublishAuthModes": _API_KEY_AUTH,
            "defaultSubscribeAuthModes": _API_KEY_AUTH,
        },
        tags=_TAGS,
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z2-7]{26}", api_id), (
        f"the API id is not 26 lowercase base32 characters: {len(api_id)} characters"
    )

    namespace = ctx.unique_name("batchns")
    appsync.create_channel_namespace(apiId=api_id, name=namespace, tags=_TAGS)
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name=namespace), "NotFoundException"
    ))

    key_id = appsync.create_api_key(apiId=api_id, description=f"sim2real-{CHECK}")["apiKey"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_api_key(apiId=api_id, id=key_id), "NotFoundException"
    ))
    assert re.fullmatch(r"da2-[a-z2-7]{26}", key_id), (
        f"the API key id is not da2- and 26 lowercase base32 characters: {len(key_id)} characters"
    )

    url = ctx.endpoint_url(api["dns"]["HTTP"]) + "/event"
    channel = f"{namespace}/orders"

    status, body = _publish_when_served(ctx, url, key_id, channel, 5)
    assert status == 200, f"publishing five events answered {status}: {body!r}"
    assert body.get("failed") == [], f"five events reported failures: {body!r}"
    indexes = sorted(e.get("index") for e in body.get("successful", []))
    assert indexes == [0, 1, 2, 3, 4], f"five events were accepted at indexes {indexes!r}: {body!r}"

    status, body = _publish_when_served(ctx, url, key_id, channel, 6)
    assert status == 400, f"publishing six events answered {status}: {body!r}"
    assert "successful" not in body, f"a refused batch still accepted events: {body!r}"
    errors = [(e.get("errorType"), e.get("message")) for e in body.get("errors", [])]
    assert errors == [("BadRequestException", "Input exceeded 5 event limit")], (
        f"six events were refused with {body!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
