"""method-request-body-json-path-maps-into-integration-header-and-query."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "method-request-body-json-path-maps-into-integration-header-and-query"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

STAGE = "live"
# The backend reflects what reached it as the x-sku header and the qty query string parameter.
_REFLECT = (
    '{"sku": "$util.escapeJavaScript($input.params(\'x-sku\'))", '
    '"qty": "$util.escapeJavaScript($input.params(\'qty\'))"}'
)


def _accept_missing(undo, *codes: str):
    """A teardown that re-raises every refusal except the resource's own not-found codes."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _throttled_retry(call, tries: int = 8):
    """Run call(), backing off only on TooManyRequestsException from the control plane."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == tries - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2**n))


def _post_json(ctx, url: str, doc: dict):
    """(status, text) of one JSON POST; status None when the connection gave no answer."""
    try:
        r = requests.post(url, data=json.dumps(doc), headers={"Content-Type": "application/json"},
                          timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    return r.status_code, r.text


def _post_until_ok(ctx, url: str, doc: dict):
    """POST until a fresh stage serves 200 through its backend; raises at the deadline."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, text = _post_json(ctx, url, doc)
        if status == 200:
            return text
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} never answered 200 within {budget:.0f}s; last {status!r} {text[:200]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """method.request.body.<JSONPath> as an integration request parameter source sends the client's
    body field to the backend as a header and as a query string value, per request; for a path naming
    no field of the body the backend reads an empty value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-parameter-mapping-sources.html
    """
    ag = ctx.client("apigateway")
    api_id = _throttled_retry(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-reqbody-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_accept_missing(
        lambda: _throttled_retry(lambda: ag.delete_rest_api(restApiId=api_id), 9), "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"CreateRestApi returned id {api_id!r}"
    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API lists {len(roots)} root resources"
    base = ctx.rest_api_url(api_id, STAGE)

    mirror = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="mirror")["id"]
    ag.put_method(restApiId=api_id, resourceId=mirror, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=mirror, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=mirror, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=mirror, httpMethod="POST", statusCode="200",
                                selectionPattern="", responseTemplates={"application/json": _REFLECT})

    order = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="order")["id"]
    ag.put_method(restApiId=api_id, resourceId=order, httpMethod="POST", authorizationType="NONE")
    wiring = {
        "integration.request.header.x-sku": "method.request.body.line.sku",
        "integration.request.querystring.qty": "method.request.body.line.count",
    }
    ag.put_integration(restApiId=api_id, resourceId=order, httpMethod="POST", type="HTTP",
                       integrationHttpMethod="POST", uri=f"{base}/mirror", requestParameters=wiring)
    ag.put_method_response(restApiId=api_id, resourceId=order, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=order, httpMethod="POST", statusCode="200",
                                selectionPattern="")
    stored = ag.get_integration(restApiId=api_id, resourceId=order, httpMethod="POST")["requestParameters"]
    assert stored == wiring, f"GetIntegration lists request parameters {stored!r}, expected {wiring!r}"

    _throttled_retry(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    ctx.on_cleanup(_accept_missing(
        lambda: _throttled_retry(lambda: ag.delete_stage(restApiId=api_id, stageName=STAGE)),
        "NotFoundException"))

    sku = ctx.unique_name("sku-")
    text = _post_until_ok(ctx, f"{base}/order", {"line": {"sku": sku, "count": 4}})
    assert json.loads(text) == {"sku": sku, "qty": "4"}, (
        f"the backend received {text[:200]!r}, expected sku {sku!r} as x-sku and '4' as qty")

    other = ctx.unique_name("sku-")
    status, text = _post_json(ctx, f"{base}/order", {"line": {"sku": other, "count": 11}})
    assert (status, json.loads(text) if status == 200 else text) == (200, {"sku": other, "qty": "11"}), (
        f"a second body must map its own fields; got {status!r} {text[:200]!r}")

    status, text = _post_json(ctx, f"{base}/order", {"line": {"sku": other}})
    assert (status, json.loads(text) if status == 200 else text) == (200, {"sku": other, "qty": ""}), (
        f"a body lacking line.count must send qty empty; got {status!r} {text[:200]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
