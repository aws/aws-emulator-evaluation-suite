"""response-template-url-encode-writes-utf8-bytes-and-tilde-as-escapes."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-url-encode-writes-utf8-bytes-and-tilde-as-escapes"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_RAW = "café~€ x.y-z_*"
# Form encoding: each UTF-8 byte as upper-case %XX, '~' too, a space as '+', and . - _ * kept.
_FORM = "caf%C3%A9%7E%E2%82%AC+x.y-z_*"
_RENDER = (
    '{"given": "$util.escapeJavaScript($input.params(\'q\'))",'
    ' "form": "$util.urlEncode($input.params(\'q\'))",'
    ' "undone": "$util.escapeJavaScript($util.urlDecode($util.urlEncode($input.params(\'q\'))))"}'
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


def _rendered(ctx, url: str, budget_s: float = 120.0) -> dict:
    """The JSON the stage renders for GET ?q=_RAW, once the new stage routes it."""
    deadline = time.monotonic() + min(budget_s, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        resp = requests.get(url, params={"q": _RAW}, headers={"Content-Type": "application/json"},
                            verify=ctx.http_verify, timeout=20)
        if resp.status_code == 200:
            return resp.json()
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered 200: last {resp.status_code} {resp.text[:200]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.urlEncode in a response template writes each UTF-8 byte of a non-ASCII character and
    '~' as upper-case %XX, keeps . - _ * as sent, and urlDecode turns the result back into the text.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-urlencode-utf8-"),
        description="sim2real urlEncode utf-8 response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))
    root = next(i["id"] for i in ag.get_resources(restApiId=api)["items"] if i["path"] == "/")
    rid = _calm(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="encode"))["id"]
    _calm(lambda: ag.put_method(
        restApiId=api, resourceId=rid, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.q": True}))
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

    body = _rendered(ctx, f"{ctx.rest_api_url(api, 'live')}/encode")
    assert body.get("given") == _RAW, (
        f"the template must see the query value decoded as {_RAW!r}; got {body!r}"
    )
    assert body.get("form") == _FORM, (
        f"urlEncode({_RAW!r}) must be {_FORM!r}; the stage rendered {body.get('form')!r}"
    )
    assert body.get("undone") == _RAW, (
        f"urlDecode(urlEncode(q)) must give back {_RAW!r}; got {body.get('undone')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
