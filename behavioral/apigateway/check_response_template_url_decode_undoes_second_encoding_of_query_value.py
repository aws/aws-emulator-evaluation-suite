"""response-template-url-decode-undoes-second-encoding-of-query-value."""
from __future__ import annotations

import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-url-decode-undoes-second-encoding-of-query-value"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "probe"

# "once" is the query value as the method request hands it over; "twice" runs it through
# $util.urlDecode a second time.
_TEMPLATE = (
    "#set($v = $input.params('v'))\n"
    "{\"once\": \"$util.escapeJavaScript($v)\", "
    "\"twice\": \"$util.escapeJavaScript($util.urlDecode($v))\"}"
)


def _paced(call):
    """``call()``, backing off on the control plane's request-rate refusal, six attempts at most."""
    for attempt in range(6):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(2.0 * 2**attempt)


def _shaped_id(value, what, form=r"[a-z0-9]+"):
    """``value``, asserted to be a string matching the id ``form``: lowercase letters and digits."""
    assert isinstance(value, str) and re.fullmatch(form, value), (
        f"{what} should match {form}; got a {type(value).__name__} "
        f"of length {len(value) if isinstance(value, str) else 'n/a'}"
    )
    return value


def _remove_api(apigw, api_id):
    """A teardown deleting the REST API; only NotFoundException counts as already gone."""

    def undo() -> None:
        try:
            _paced(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url):
    """``(status, text)`` of a GET, error statuses included."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _get_when_served(ctx, url):
    """Poll a GET until the new stage answers 200 or the wait runs out; the last answer."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            status, text = _get(ctx, url)
        except OSError as exc:
            status, text = None, repr(exc)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


def _rendered(ctx, url):
    status, text = _get(ctx, url)
    assert status == 200, f"GET {url.split('?', 1)[-1]!r} answered {status!r}: {text[:300]!r}"
    return json.loads(text)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A query value reaches the mapping template decoded once, so $util.urlDecode in a response
    template undoes a second layer of escapes and turns a '+' the first decode left into a space,
    while a value with no escapes left renders the same either way.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-urldec2-"),
        description="sim2real urlDecode of a query value",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    _shaped_id(api_id, "the REST API id", r"[a-z0-9]{10}")

    root_id = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    _shaped_id(root_id, "the root resource id")
    probe_id = _paced(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root_id, pathPart="decode"))["id"]
    _shaped_id(probe_id, "the decode resource id")
    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=probe_id, httpMethod="GET", authorizationType="NONE"))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=probe_id, httpMethod="GET", statusCode="200"))
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=probe_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": "{\"statusCode\": 200}"}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=probe_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _TEMPLATE}))
    _paced(lambda: apigw.create_deployment(
        restApiId=api_id, stageName=_STAGE, description="sim2real urlDecode"))

    url = ctx.api_url(api_id, _STAGE).rstrip("/") + "/decode"
    tag = secrets.token_hex(4)

    # The legal neighbour: nothing left to decode after the first pass.
    status, text = _get_when_served(ctx, f"{url}?v=plain-{tag}")
    assert status == 200, f"GET /decode answered {status!r}: {text[:300]!r}"
    plain = json.loads(text)
    assert plain == {"once": f"plain-{tag}", "twice": f"plain-{tag}"}, (
        f"a value with no escapes must render unchanged by urlDecode; got {plain!r}"
    )

    # %25 is '%': the wire carries a%252Bb%2520c%2526d%253De, the template sees a%2Bb%20c%26d%3De.
    layered = _rendered(ctx, f"{url}?v=a%252Bb%2520c%2526d%253De-{tag}")
    assert layered == {"once": f"a%2Bb%20c%26d%3De-{tag}", "twice": f"a+b c&d=e-{tag}"}, (
        "the template must see one decode of the query value and urlDecode must undo the second "
        f"layer; got {layered!r}"
    )

    # %2B arrives as a literal '+', which form decoding then reads as a space.
    plus = _rendered(ctx, f"{url}?v=x%2By-{tag}")
    assert plus == {"once": f"x+y-{tag}", "twice": f"x y-{tag}"}, (
        f"a '+' left by the first decode must become a space under urlDecode; got {plus!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
