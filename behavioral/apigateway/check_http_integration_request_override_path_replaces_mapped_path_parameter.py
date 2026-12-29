"""http-integration-request-override-path-replaces-mapped-path-parameter."""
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

CHECK = "http-integration-request-override-path-replaces-mapped-path-parameter"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_STAGE = "edge"

# The relay maps the client's {item} into the backend path, then a request template replaces
# that mapped value whenever the client names a substitute in a header.
_RELAY_TEMPLATE = (
    "#set($swap = $input.params('x-swap'))\n"
    "#if($swap != \"\")\n"
    "#set($context.requestOverride.path.item = $swap)\n"
    "#end\n"
    "{}"
)
_BACKEND_TEMPLATE = "{\"item\": \"$util.escapeJavaScript($input.params('item'))\"}"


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


def _get_when_served(ctx, url, headers=None):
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


def _path_method(apigw, api_id, resource_id):
    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.path.item": True}))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200"))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.requestOverride.path set in a request template replaces the path parameter the
    integration request maps from the client, so the HTTP backend receives the template's value;
    a request that sets no override reaches the backend with the client's path value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ovpath-"),
        description="sim2real request override of a path parameter",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    _shaped_id(api_id, "the REST API id", r"[a-z0-9]{10}")

    resources = apigw.get_resources(restApiId=api_id)["items"]
    root_id = next(r["id"] for r in resources if r["path"] == "/")
    _shaped_id(root_id, "the root resource id")

    def child(parent, part):
        made = _paced(lambda: apigw.create_resource(
            restApiId=api_id, parentId=parent, pathPart=part))["id"]
        return _shaped_id(made, f"the {part} resource id")

    backend_id = child(child(root_id, "backend"), "{item}")
    relay_id = child(child(root_id, "relay"), "{item}")

    _path_method(apigw, api_id, backend_id)
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": "{\"statusCode\": 200}"}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=backend_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _BACKEND_TEMPLATE}))

    base = ctx.api_url(api_id, _STAGE).rstrip("/")
    _path_method(apigw, api_id, relay_id)
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=relay_id, httpMethod="GET", type="HTTP",
        integrationHttpMethod="GET", uri=base + "/backend/{item}",
        requestParameters={"integration.request.path.item": "method.request.path.item"},
        requestTemplates={"application/json": _RELAY_TEMPLATE}))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=relay_id, httpMethod="GET", statusCode="200"))

    _paced(lambda: apigw.create_deployment(
        restApiId=api_id, stageName=_STAGE, description="sim2real path override"))

    sent = f"client-{secrets.token_hex(4)}"
    swapped = f"template-{secrets.token_hex(4)}"

    status, text = _get_when_served(ctx, f"{base}/relay/{sent}")
    assert status == 200, f"GET /relay/{sent} answered {status!r}: {text[:300]!r}"
    plain = json.loads(text)
    assert plain == {"item": sent}, (
        f"without an override the backend should see the client's path value {sent!r}; got {plain!r}"
    )

    status, text = _get(ctx, f"{base}/relay/{sent}", {"x-swap": swapped})
    assert status == 200, f"GET /relay/{sent} with x-swap answered {status!r}: {text[:300]!r}"
    overridden = json.loads(text)
    assert overridden == {"item": swapped}, (
        f"the template's path override {swapped!r} should replace the mapped {sent!r} at the "
        f"backend; got {overridden!r}"
    )

    # The backend read alone renders exactly the path it is called with.
    status, text = _get(ctx, f"{base}/backend/{swapped}")
    direct = json.loads(text) if status == 200 else text
    assert (status, direct) == (200, {"item": swapped}), (
        f"GET /backend/{swapped} should render its own path value; got {status!r} {direct!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
