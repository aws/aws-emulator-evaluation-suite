"""event-publish-iam-only-namespace-rejects-api-key-until-updated."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-publish-iam-only-namespace-rejects-api-key-until-updated"
GROUP = "event-api-publish"
SERVICES = ["appsync"]

_KEY_AUTH = [{"authType": "API_KEY"}]
_IAM_AUTH = [{"authType": "AWS_IAM"}]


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


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A namespace whose publishAuthModes is AWS_IAM refuses an API-key publish with 401 while a
    sibling namespace on the API defaults accepts the same key, until the namespace allows API_KEY.

    Reference: https://docs.aws.amazon.com/appsync/latest/eventapi/configure-event-api-auth.html
    """
    appsync = ctx.client("appsync")
    config = {
        "authProviders": _KEY_AUTH + _IAM_AUTH,
        "connectionAuthModes": _KEY_AUTH,
        "defaultPublishAuthModes": _KEY_AUTH,
        "defaultSubscribeAuthModes": _KEY_AUTH,
    }
    api = appsync.create_api(
        name=ctx.unique_name("sim2real-behav-nsauth-"), eventConfig=config,
        tags={"sim2real": CHECK},
    )["api"]
    api_id = api["apiId"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api(apiId=api_id), "NotFoundException"))

    key_id = appsync.create_api_key(apiId=api_id)["apiKey"]["id"]
    ctx.on_cleanup(_teardown(lambda: appsync.delete_api_key(apiId=api_id, id=key_id),
                             "NotFoundException"))
    appsync.create_channel_namespace(apiId=api_id, name="lobby", tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="lobby"),
        "NotFoundException"))
    appsync.create_channel_namespace(
        apiId=api_id, name="vault", publishAuthModes=_IAM_AUTH, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(
        lambda: appsync.delete_channel_namespace(apiId=api_id, name="vault"),
        "NotFoundException"))

    host = api["dns"]["HTTP"]
    event = [json.dumps({"door": "front"})]

    status, body = _send(ctx, host, key_id, "lobby/visitors", event, await_auth=True)
    assert status == 200 and body["failed"] == [], (
        f"the API-key publish to the default-auth namespace was not accepted: {status} {body!r}"
    )

    status, body = _send(ctx, host, key_id, "vault/visitors", event)
    assert (status, body) == (401, {"errors": [{"errorType": "UnauthorizedException"}]}), (
        f"an API-key publish to the AWS_IAM-only namespace answered {status}: {body!r}"
    )

    stored = appsync.get_channel_namespace(apiId=api_id, name="vault")["channelNamespace"]
    assert stored["publishAuthModes"] == _IAM_AUTH, (
        f"the refused namespace reads publishAuthModes {stored['publishAuthModes']!r}"
    )

    appsync.update_channel_namespace(apiId=api_id, name="vault", publishAuthModes=_KEY_AUTH)
    stored = appsync.get_channel_namespace(apiId=api_id, name="vault")["channelNamespace"]
    assert stored["publishAuthModes"] == _KEY_AUTH, (
        f"after the update the namespace reads publishAuthModes {stored['publishAuthModes']!r}"
    )
    # The auth change reaches the data plane eventually: poll the identical publish until it lands.
    status, body = _send(ctx, host, key_id, "vault/visitors", event, await_auth=True)
    assert status == 200 and body["failed"] == [], (
        f"the identical publish after allowing API_KEY answered {status}: {body!r}"
    )
    assert [e["index"] for e in body["successful"]] == [0], (
        f"the publish after the update acknowledged {body['successful']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
