"""apigw-response-template-base64encode-encodes-a-header."""
from __future__ import annotations

import base64
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-response-template-base64encode-encodes-a-header"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_RENDER = (
    '{"sent": "$input.params(\'x-blob\')",\n'
    ' "encoded": "$util.base64Encode($input.params(\'x-blob\'))",\n'
    ' "decoded": "$util.base64Decode($util.base64Encode($input.params(\'x-blob\')))"}'
)
# Three lengths: a multiple of three (no padding), and remainders 2 and 1 (one and two '=');
# '?' and '>' make the standard alphabet's '/' and '+' appear in the encoding.
_VALUES = ("abc", "??>>~", "a?>?")


def _erase(delete, *gone: str):
    """A cleanup step; only the resource's own not-found code counts as done."""

    def step() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return step


def _throttle_safe(call, *, attempts: int = 8):
    """call(), repeated with exponential backoff only on TooManyRequestsException."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(8.0, 2.0**n))


def _get(ctx, url: str, blob: str):
    """(status, parsed body or text) of a GET carrying the x-blob header."""
    answer = requests.get(url, headers={"x-blob": blob}, timeout=20, verify=ctx.http_verify)
    try:
        return answer.status_code, answer.json()
    except ValueError:
        return answer.status_code, answer.text


def _live(ctx, url: str, blob: str, *, budget_s: float = 150.0):
    """GET until the just-deployed stage answers 200; raises with the last answer otherwise."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, max(10.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            status, body = _get(ctx, url, blob)
        except requests.ConnectionError as exc:
            # A new API's host can take a while to resolve; the deadline below still bounds it.
            status, body = None, repr(exc)
        if status == 200:
            return body
        if time.monotonic() >= deadline:
            raise AssertionError(f"GET {url} never answered 200; last {status!r} {body!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.base64Encode in an integration response template renders a method request header as
    standard padded base64, and $util.base64Decode of that output restores the header unchanged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")

    api_id = _throttle_safe(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-b64-"),
        description="sim2real base64Encode response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_erase(lambda: _throttle_safe(lambda: ag.delete_rest_api(restApiId=api_id)),
                          "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = _throttle_safe(lambda: ag.create_resource(
        restApiId=api_id, parentId=root, pathPart="blob"))["id"]
    ctx.on_cleanup(_erase(lambda: _throttle_safe(
        lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)), "NotFoundException"))

    _throttle_safe(lambda: ag.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.header.x-blob": True}))
    _throttle_safe(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _throttle_safe(lambda: ag.put_method_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200"))
    _throttle_safe(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _RENDER}))

    stage = "b64"
    _throttle_safe(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_erase(lambda: _throttle_safe(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/blob"

    stored = ag.get_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200")
    assert stored.get("responseTemplates") == {"application/json": _RENDER}, (
        f"GetIntegrationResponse must return the template as written, got "
        f"{stored.get('responseTemplates')!r}"
    )

    for n, blob in enumerate(_VALUES):
        rendered = _live(ctx, url, blob) if n == 0 else _get(ctx, url, blob)[1]
        want = base64.b64encode(blob.encode()).decode()
        assert rendered == {"sent": blob, "encoded": want, "decoded": blob}, (
            f"header {blob!r} must render as sent={blob!r}, encoded={want!r}, decoded={blob!r}; "
            f"the stage answered {rendered!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
