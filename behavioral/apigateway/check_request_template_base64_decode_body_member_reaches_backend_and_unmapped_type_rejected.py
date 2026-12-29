"""request-template-base64-decode-body-member-reaches-backend-and-unmapped-type-rejected."""
from __future__ import annotations

import base64
import json
import re
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-base64-decode-body-member-reaches-backend-and-unmapped-type-rejected"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "wire"

# The relay's request template decodes one body member and hands it, and the member as sent,
# to the backend as headers; the backend renders the headers it received.
_RELAY_TEMPLATE = (
    "#set($blob = $input.path('$.blob'))\n"
    "#set($context.requestOverride.header.X-Plain = $util.base64Decode($blob))\n"
    "#set($context.requestOverride.header.X-Kept = $blob)\n"
    "{}"
)
_BACKEND_TEMPLATE = (
    "{\"plain\": \"$util.escapeJavaScript($input.params('X-Plain'))\", "
    "\"kept\": \"$util.escapeJavaScript($input.params('X-Kept'))\"}"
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


def _post(ctx, url, body, content_type):
    """``(status, text)`` of a POST, error statuses included."""
    req = urllib.request.Request(
        url, data=body.encode("utf-8"), headers={"Content-Type": content_type}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _post_when_served(ctx, url, body):
    """Poll a JSON POST until the new stage answers 200 or the wait runs out; the last answer."""
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        try:
            status, text = _post(ctx, url, body, "application/json")
        except OSError as exc:
            status, text = None, repr(exc)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.base64Decode in a request template decodes a JSON body member, '+' '/' and '=' alphabet
    included, into the value the HTTP backend receives; with passthrough NEVER a text/plain body
    has no template and is refused 415 Unsupported Media Type before it reaches the backend.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-b64body-"),
        description="sim2real base64Decode of a request body member",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    _shaped_id(api_id, "the REST API id", r"[a-z0-9]{10}")

    root_id = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    _shaped_id(root_id, "the root resource id")
    backend_id = _paced(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root_id, pathPart="backend"))["id"]
    _shaped_id(backend_id, "the backend resource id")
    relay_id = _paced(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root_id, pathPart="relay"))["id"]
    _shaped_id(relay_id, "the relay resource id")

    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", authorizationType="NONE"))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", statusCode="200"))
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": "{\"statusCode\": 200}"}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _BACKEND_TEMPLATE}))

    base = ctx.api_url(api_id, _STAGE).rstrip("/")
    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=relay_id, httpMethod="POST", authorizationType="NONE"))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=relay_id, httpMethod="POST", statusCode="200"))
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=relay_id, httpMethod="POST", type="HTTP",
        integrationHttpMethod="GET", uri=base + "/backend", passthroughBehavior="NEVER",
        requestTemplates={"application/json": _RELAY_TEMPLATE}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=relay_id, httpMethod="POST", statusCode="200"))

    _paced(lambda: apigw.create_deployment(
        restApiId=api_id, stageName=_STAGE, description="sim2real base64Decode body"))

    # Aligned on 3-byte groups, '???' encodes to 'Pz8/' and '?>~' to 'Pz5+'; 13 bytes leave '=='.
    plain = f"???{secrets.token_hex(3)}?>~!"
    blob = base64.b64encode(plain.encode("ascii")).decode("ascii")
    assert "+" in blob and "/" in blob and blob.endswith("="), f"test value {blob!r} lost its alphabet"
    body = json.dumps({"blob": blob})

    status, text = _post_when_served(ctx, f"{base}/relay", body)
    assert status == 200, f"POST /relay as JSON answered {status!r}: {text[:300]!r}"
    seen = json.loads(text)
    assert seen == {"plain": plain, "kept": blob}, (
        f"the backend should receive the decoded {plain!r} beside the member as sent {blob!r}; "
        f"got {seen!r}"
    )

    status, text = _post(ctx, f"{base}/relay", body, "text/plain")
    assert status == 415, f"a text/plain body with passthrough NEVER answered {status!r}: {text!r}"
    refusal = json.loads(text)
    assert refusal == {"message": "Unsupported Media Type"}, (
        f"the 415 body should be API Gateway's own refusal, not a backend render; got {refusal!r}"
    )

    # The identical body sent as JSON again is decoded and relayed.
    status, text = _post(ctx, f"{base}/relay", body, "application/json")
    again = json.loads(text) if status == 200 else text
    assert (status, again) == (200, {"plain": plain, "kept": blob}), (
        f"the JSON request after the refusal should relay the decoded value; got {status!r} {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
