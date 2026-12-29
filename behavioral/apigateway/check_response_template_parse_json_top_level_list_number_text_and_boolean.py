"""response-template-parse-json-top-level-list-number-text-and-boolean."""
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

CHECK = "response-template-parse-json-top-level-list-number-text-and-boolean"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "docs"

# x-kind picks the branch that reads the parsed x-doc header as the value its JSON names.
_TEMPLATE = (
    "#set($doc = $util.parseJson($input.params('x-doc')))\n"
    "#set($kind = $input.params('x-kind'))\n"
    "#if($kind == 'list')\n"
    "{\"size\": $doc.size(), \"first\": $doc.get(0), \"last\": $doc.get(2)}\n"
    "#elseif($kind == 'number')\n"
    "{\"shown\": \"$doc\", \"equal\": \"#if($doc == 41)yes#{else}no#end\"}\n"
    "#elseif($kind == 'text')\n"
    "{\"upper\": \"$doc.toUpperCase()\", \"length\": $doc.length()}\n"
    "#elseif($kind == 'flag')\n"
    "{\"chosen\": \"#if($doc)on#{else}off#end\", \"shown\": \"$doc\"}\n"
    "#else\n"
    "{\"raw\": \"$util.escapeJavaScript($input.params('x-doc'))\"}\n"
    "#end"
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


def _get(ctx, url, headers):
    """``(status, text)`` of a GET, error statuses included."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _get_when_served(ctx, url, headers):
    """Poll a GET until the new stage answers 200 or the wait runs out; the last answer."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            status, text = _get(ctx, url, headers)
        except OSError as exc:
            status, text = None, repr(exc)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


def _parsed(ctx, url, kind, doc):
    status, text = _get(ctx, url, {"x-kind": kind, "x-doc": doc})
    assert status == 200, f"x-kind {kind} with x-doc {doc!r} answered {status!r}: {text[:300]!r}"
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"x-kind {kind} with x-doc {doc!r} rendered non-JSON {text!r}") from exc


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.parseJson in a response template turns a top-level JSON array into a list and a quoted
    string into its text, while a bare top-level number or boolean parses to an empty value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pjtop-"),
        description="sim2real parseJson of top-level values",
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
        restApiId=api_id, parentId=root_id, pathPart="parse"))["id"]
    _shaped_id(res_id, "the parse resource id")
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
        restApiId=api_id, stageName=_STAGE, description="sim2real parseJson top level"))

    url = ctx.api_url(api_id, _STAGE).rstrip("/") + "/parse"
    word = f"tok{secrets.token_hex(3)}"

    # The legal neighbour: the same header unparsed is the JSON text as sent.
    status, text = _get_when_served(ctx, url, {"x-kind": "raw", "x-doc": "[7,8,9]"})
    assert status == 200, f"GET /parse answered {status!r}: {text[:300]!r}"
    raw = json.loads(text)
    assert raw == {"raw": "[7,8,9]"}, f"the unparsed header should render as sent; got {raw!r}"

    listed = _parsed(ctx, url, "list", "[7,8,9]")
    assert listed == {"size": 3, "first": 7, "last": 9}, (
        f"a top-level array should parse to a three-element list; rendered {listed!r}"
    )

    # A bare number is not parsed to a value: it renders empty and does not equal 41.
    number = _parsed(ctx, url, "number", "41")
    assert number == {"shown": "", "equal": "no"}, (
        f"a top-level 41 should parse to an empty value; rendered {number!r}"
    )

    text_doc = _parsed(ctx, url, "text", json.dumps(word))
    assert text_doc == {"upper": word.upper(), "length": len(word)}, (
        f"a top-level JSON string should parse to its text {word!r}; rendered {text_doc!r}"
    )

    # Nor is a bare boolean: false and true both render empty, which #if reads as true.
    off = _parsed(ctx, url, "flag", "false")
    on = _parsed(ctx, url, "flag", "true")
    assert (off, on) == ({"chosen": "on", "shown": ""}, {"chosen": "on", "shown": ""}), (
        f"top-level false and true should both parse to an empty value; rendered {off!r} and {on!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
