"""response-template-url-decode-joins-utf8-escape-bytes-in-either-hex-case."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-url-decode-joins-utf8-escape-bytes-in-either-hex-case"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Two- and three-byte UTF-8 sequences: e-acute is C3 A9, the euro sign E2 82 AC.
_UPPER = "caf%C3%A9+%E2%82%AC4"
_LOWER = "caf%c3%a9+%e2%82%ac4"
_TEXT = "café €4"
_RENDER = (
    '{"sent": "$input.params(\'x-coded\')",'
    ' "plain": "$util.urlDecode($input.params(\'x-coded\'))"}'
)


def _gone_ok(delete, *missing: str):
    """Cleanup that tolerates only the resource's own not-found codes."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _calm(call, attempts: int = 8):
    """call(), sent again with backoff only while the control plane throttles."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(6.0, 0.5 * 2**n))


def _rendered(ctx, url: str, coded: str, budget_s: float = 120.0) -> dict:
    """The JSON the stage renders for a GET carrying x-coded, once the new stage routes it."""
    deadline = time.monotonic() + min(budget_s, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        resp = requests.get(url, headers={"Content-Type": "application/json", "x-coded": coded},
                            verify=ctx.http_verify, timeout=20)
        if resp.status_code == 200:
            return resp.json()
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered 200: last {resp.status_code} {resp.text[:200]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.urlDecode in a response template joins percent-escaped UTF-8 bytes into their two- and
    three-byte characters, reading the hex digits the same in upper and lower case.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-urldecode-utf8-"),
        description="sim2real urlDecode utf-8 response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))
    root = next(i["id"] for i in ag.get_resources(restApiId=api)["items"] if i["path"] == "/")
    rid = _calm(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="decode"))["id"]
    _calm(lambda: ag.put_method(
        restApiId=api, resourceId=rid, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.header.x-coded": True}))
    _calm(lambda: ag.put_integration(
        restApiId=api, resourceId=rid, httpMethod="GET", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": '{"statusCode": 200}'}))
    _calm(lambda: ag.put_method_response(
        restApiId=api, resourceId=rid, httpMethod="GET", statusCode="200"))
    _calm(lambda: ag.put_integration_response(
        restApiId=api, resourceId=rid, httpMethod="GET", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": _RENDER}))

    _calm(lambda: ag.create_deployment(restApiId=api, stageName="live"))
    ctx.on_cleanup(_gone_ok(
        lambda: _calm(lambda: ag.delete_stage(restApiId=api, stageName="live")),
        "NotFoundException"))
    url = f"{ctx.rest_api_url(api, 'live')}/decode"

    upper = _rendered(ctx, url, _UPPER)
    assert upper.get("sent") == _UPPER, (
        f"the template's own copy of the header must be the escapes as sent, {_UPPER!r}; "
        f"got {upper!r}"
    )
    assert upper.get("plain") == _TEXT, (
        f"urlDecode({_UPPER!r}) must join the UTF-8 bytes into {_TEXT!r}; got {upper.get('plain')!r}"
    )

    lower = _rendered(ctx, url, _LOWER)
    assert lower == {"sent": _LOWER, "plain": _TEXT}, (
        f"lower-case hex escapes must decode to the same {_TEXT!r}; got {lower!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
