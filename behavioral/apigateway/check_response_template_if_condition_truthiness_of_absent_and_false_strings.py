"""response-template-if-condition-truthiness-of-absent-and-false-strings."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-if-condition-truthiness-of-absent-and-false-strings"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "cond"

# Each key renders yes or no from one #if over the x-flag header or a fixed operand.
_TEMPLATE = (
    "#set($flag = $input.params('x-flag'))\n"
    "{\"bare\": \"#if($flag)yes#{else}no#end\", "
    "\"negated\": \"#if(!$flag)yes#{else}no#end\", "
    "\"blank\": \"#if($flag == '')yes#{else}no#end\", "
    "\"word\": \"#if($flag == 'false')yes#{else}no#end\", "
    "\"unset\": \"#if($neverAssigned)yes#{else}no#end\", "
    "\"unsetblank\": \"#if($neverAssigned == '')yes#{else}no#end\", "
    "\"literal\": \"#if(false)yes#{else}no#end\"}"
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


def _get(ctx, url, headers=None):
    """``(status, text)`` of a GET, error statuses included."""
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """#if in a response template is false only for the literal false: an absent header and a
    reference never assigned both read as the empty string, which #if takes as true, as is 'false'.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-iftruth-"),
        description="sim2real #if truthiness in a response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    _shaped_id(api_id, "the REST API id", r"[a-z0-9]{10}")

    root_id = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    _shaped_id(root_id, "the root resource id")
    res_id = _paced(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root_id, pathPart="flag"))["id"]
    _shaped_id(res_id, "the flag resource id")
    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE"))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200"))
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": "{\"statusCode\": 200}"}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _TEMPLATE}))
    _paced(lambda: apigw.create_deployment(
        restApiId=api_id, stageName=_STAGE, description="sim2real #if truthiness"))

    url = ctx.api_url(api_id, _STAGE).rstrip("/") + "/flag"

    status, text = _get_when_served(ctx, url)
    assert status == 200, f"GET /flag answered {status!r}: {text[:300]!r}"
    absent = json.loads(text)
    assert absent == {"bare": "yes", "negated": "no", "blank": "yes", "word": "no",
                      "unset": "yes", "unsetblank": "yes", "literal": "no"}, (
        f"an absent header and an unassigned reference should both read as a set empty string; "
        f"the conditions rendered {absent!r}"
    )

    status, text = _get(ctx, url, {"x-flag": "false"})
    assert status == 200, f"GET /flag with x-flag: false answered {status!r}: {text[:300]!r}"
    word = json.loads(text)
    assert word == {"bare": "yes", "negated": "no", "blank": "no", "word": "yes",
                    "unset": "yes", "unsetblank": "yes", "literal": "no"}, (
        f"the header string 'false' is a non-empty string, not the boolean; rendered {word!r}"
    )

    status, text = _get(ctx, url, {"x-flag": "on"})
    assert status == 200, f"GET /flag with x-flag: on answered {status!r}: {text[:300]!r}"
    on = json.loads(text)
    assert on == {"bare": "yes", "negated": "no", "blank": "no", "word": "no",
                  "unset": "yes", "unsetblank": "yes", "literal": "no"}, (
        f"with x-flag: on the conditions rendered {on!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
