"""put-method-without-api-key-flag-serves-keyless-beside-required-sibling."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-without-api-key-flag-serves-keyless-beside-required-sibling"
GROUP = "methods"
SERVICES = ["apigateway"]

_STAGE = "live"


def _wait_cap(ctx, cap_s):
    """The longer of 5 s and ``cap_s``, kept 30 s inside what the runner still allows."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: a throttled delete backs off, a bounded number of times."""

    def undo():
        pause = 2.0
        for attempt in range(8):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _mock_get(apigw, api_id, resource_id, reply, **method_args):
    """A GET on ``resource_id`` whose MOCK integration answers 200 with ``reply``; the PutMethod answer."""
    put = apigw.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET",
        authorizationType="NONE", **method_args,
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
    )
    apigw.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": reply},
    )
    return put


def _fetch(ctx, url):
    resp = requests.get(url, verify=ctx.http_verify, timeout=15)
    return resp.status_code, resp.text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A method put without apiKeyRequired reports it false and its deployed stage serves a request
    carrying no API key, while a sibling method put with apiKeyRequired true refuses that request.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutMethod.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-keyflag-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    open_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="open")["id"]
    guarded_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="guarded")["id"]

    open_reply = '{"door":"open"}'
    put = _mock_get(apigw, api_id, open_id, open_reply)
    assert put.get("apiKeyRequired") is False, (
        f"PutMethod without apiKeyRequired answered apiKeyRequired={put.get('apiKeyRequired')!r}, expected False"
    )
    read = apigw.get_method(restApiId=api_id, resourceId=open_id, httpMethod="GET")
    assert read.get("apiKeyRequired") is False, (
        f"GetMethod read apiKeyRequired={read.get('apiKeyRequired')!r} for the unflagged method, expected False"
    )
    sibling = _mock_get(apigw, api_id, guarded_id, '{"door":"guarded"}', apiKeyRequired=True)
    assert sibling.get("apiKeyRequired") is True, (
        f"PutMethod with apiKeyRequired true answered {sibling.get('apiKeyRequired')!r}"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE).rstrip("/")

    # A new deployment reaches the stage asynchronously.
    deadline = time.monotonic() + _wait_cap(ctx, 180.0)
    while True:
        status, body = _fetch(ctx, f"{base}/open")
        if status == 200:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the unflagged method was never served without a key; last answer {status} {body[:200]!r}"
            )
        time.sleep(2)
    assert body == open_reply, f"the keyless request to /open returned {body!r}, expected {open_reply!r}"

    status, body = _fetch(ctx, f"{base}/guarded")
    try:
        message = json.loads(body).get("message")
    except ValueError:
        message = None
    assert (status, message) == (403, "Forbidden"), (
        f"the keyless request to the key-required sibling got {status} {body[:200]!r}, expected 403 Forbidden"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
