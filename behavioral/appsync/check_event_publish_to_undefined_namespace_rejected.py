"""event-publish-to-undefined-namespace-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-to-undefined-namespace-rejected"
GROUP = "event-publish"
SERVICES = ["appsync"]

_AUTH = [{"authType": "AWS_IAM"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(ctx) -> ssl.SSLContext:
    """A TLS context that verifies as ``ctx.http_verify`` says: on, off, or against a CA bundle."""
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    if verify is False:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    return tls


def _publish(ctx, url: str, channel: str, events: list[dict]) -> tuple[int, dict]:
    """POST events to ``channel`` signed for appsync with the run's own keys; a 4xx is a result."""
    body = json.dumps({"channel": channel, "events": [json.dumps(e) for e in events]}).encode()
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    headers = {"Content-Type": "application/json"}
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    http = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _accepted(ctx, url: str, channel: str, events: list[dict], what: str) -> dict:
    """Publish until the endpoint answers 200; a namespace reaches the data plane asynchronously."""
    deadline = time.monotonic() + 90
    while True:
        status, body = _publish(ctx, url, channel, events)
        if status == 200:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: publishing kept answering {status} {body!r}")
        time.sleep(3)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """The Event API HTTP endpoint accepts a publish only to a channel under a defined namespace:
    one under an undefined namespace is refused 401 Unauthorized, and the identical publish
    succeeds once that namespace exists.
    """
    appsync = ctx.client("appsync")
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-evpub-"),
        eventConfig={
            "authProviders": _AUTH,
            "connectionAuthModes": _AUTH,
            "defaultPublishAuthModes": _AUTH,
            "defaultSubscribeAuthModes": _AUTH,
        },
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    appsync.create_channel_namespace(apiId=api_id, name="orders")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name="orders"),
            "NotFoundException",
        )
    )
    url = ctx.endpoint_url(api["dns"]["HTTP"]) + "/event"
    events = [{"sku": "A-1", "qty": 2}, {"sku": "B-7", "qty": 1}]

    done = _accepted(ctx, url, "orders/east", events, "the defined namespace")
    indexes = sorted(e["index"] for e in done["successful"])
    assert indexes == [0, 1] and done["failed"] == [], (
        f"publishing two events to a defined namespace reported {done!r}"
    )

    refused = _publish(ctx, url, "returns/east", events)
    expected = (401, {"errors": [{"errorType": "UnauthorizedException"}]})
    assert refused == expected, f"the undefined namespace gave {refused!r}, want {expected!r}"

    appsync.create_channel_namespace(apiId=api_id, name="returns")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_channel_namespace(apiId=api_id, name="returns"),
            "NotFoundException",
        )
    )
    later = _accepted(ctx, url, "returns/east", events, "the namespace once created")
    assert sorted(e["index"] for e in later["successful"]) == [0, 1] and later["failed"] == [], (
        f"the identical publish after creating the namespace reported {later!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
