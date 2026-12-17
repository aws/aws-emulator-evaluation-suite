"""request-template-escape-javascript-writes-non-ascii-as-unicode-escapes."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-escape-javascript-writes-non-ascii-as-unicode-escapes"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_NON_ASCII = "café €\nend"
_ASCII = "cafe end"
# Velocity single-quoted literals keep each backslash as written, so these are the escaped forms;
# the length and inequality guards hold the 201 branch to the 21-character escaped text.
_REQUEST = (
    "#set($e = $util.escapeJavaScript($input.params('t')))\n"
    r"#if($e.length() == 21 && $e != $input.params('t') && $e == 'caf\u00E9 \u20AC\nend')"
    "#set($s = 201)"
    r"#elseif($e == 'caf\u00e9 \u20ac\nend')#set($s = 202)"
    "#elseif($e == $input.params('t'))#set($s = 203)"
    "#{else}#set($s = 200)#end\n"
    '{"statusCode": $s}'
)
_VERDICTS = {"200": "other", "201": "upper-hex", "202": "lower-hex", "203": "unchanged"}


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


def _routed(ctx, url: str, text: str, budget_s: float = 120.0) -> tuple[int, dict]:
    """(status, body) of GET ?t=text once the new stage routes it past its 403."""
    deadline = time.monotonic() + min(budget_s, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        resp = requests.get(url, params={"t": text}, headers={"Content-Type": "application/json"},
                            verify=ctx.http_verify, timeout=20)
        if resp.status_code != 403:
            return resp.status_code, resp.json()
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never routed: last {resp.status_code} {resp.text[:200]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.escapeJavaScript in a MOCK request template writes each non-ASCII character as an
    upper-case \\uXXXX escape and a newline as \\n, and leaves printable ASCII text unchanged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-escjs-unicode-"),
        description="sim2real escapeJavaScript request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))
    root = next(i["id"] for i in ag.get_resources(restApiId=api)["items"] if i["path"] == "/")
    rid = _calm(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="escape"))["id"]
    _calm(lambda: ag.put_method(
        restApiId=api, resourceId=rid, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.t": True}))
    _calm(lambda: ag.put_integration(
        restApiId=api, resourceId=rid, httpMethod="GET", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _REQUEST}))
    for status, verdict in _VERDICTS.items():
        _calm(lambda s=status: ag.put_method_response(
            restApiId=api, resourceId=rid, httpMethod="GET", statusCode=s))
        _calm(lambda s=status, v=verdict: ag.put_integration_response(
            restApiId=api, resourceId=rid, httpMethod="GET", statusCode=s,
            selectionPattern="" if s == "200" else s,
            responseTemplates={"application/json": f'{{"escaped": "{v}"}}'}))

    _calm(lambda: ag.create_deployment(restApiId=api, stageName="live"))
    ctx.on_cleanup(_gone_ok(
        lambda: _calm(lambda: ag.delete_stage(restApiId=api, stageName="live")),
        "NotFoundException"))
    url = f"{ctx.rest_api_url(api, 'live')}/escape"

    got = _routed(ctx, url, _NON_ASCII)
    assert got == (201, {"escaped": "upper-hex"}), (
        f"escapeJavaScript({_NON_ASCII!r}) must equal 'caf\\u00E9 \\u20AC\\nend' with upper-case "
        f"hex; the template routed {got!r}"
    )

    plain = _routed(ctx, url, _ASCII)
    assert plain == (203, {"escaped": "unchanged"}), (
        f"escapeJavaScript({_ASCII!r}) must return the text unchanged; the template routed {plain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
