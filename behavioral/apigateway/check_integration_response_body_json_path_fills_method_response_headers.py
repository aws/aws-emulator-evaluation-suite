"""integration-response-body-json-path-fills-method-response-headers."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-response-body-json-path-fills-method-response-headers"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

STAGE = "prod"


def _gone_ok(undo, *codes: str):
    """Cleanup that runs undo() and accepts only the listed not-found codes as already gone."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _with_backoff(call, tries: int = 8):
    """call(), repeated with backoff only while the control plane answers TooManyRequestsException."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == tries - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2**n))


def _fetch(ctx, url: str):
    """(status, lower-cased headers, text) of one GET; None status when no answer came back."""
    try:
        r = requests.get(url, timeout=20, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, {}, repr(exc)
    return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.text


def _first_success(ctx, url: str):
    """GET url until the fresh stage and its backend answer 200; raises at the deadline."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, head, text = _fetch(ctx, url)
        if status == 200:
            return head, text
        if time.monotonic() >= deadline:
            raise AssertionError(f"GET {url} never answered 200 within {budget:.0f}s; last {status!r} {text[:200]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A method response header mapped from integration.response.body.<path> carries that field of
    the backend's JSON body, integration.response.body carries the whole body, and a path that
    names no field sends its header with an empty value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-parameter-mapping-sources.html
    """
    ag = ctx.client("apigateway")
    order_id = ctx.unique_name("ord-")
    payload = {"order": {"id": order_id, "qty": 3}, "state": "packed"}

    api_id = _with_backoff(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-irbody-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _with_backoff(lambda: ag.delete_rest_api(restApiId=api_id), 9),
                            "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"CreateRestApi returned id {api_id!r}"
    root = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(root) == 1, f"a new REST API lists {len(root)} root resources"
    base = ctx.rest_api_url(api_id, STAGE)

    # The backend: a MOCK route whose integration response writes the order document.
    store = ag.create_resource(restApiId=api_id, parentId=root[0], pathPart="store")["id"]
    ag.put_method(restApiId=api_id, resourceId=store, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=store, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=store, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=store, httpMethod="GET", statusCode="200",
                                selectionPattern="",
                                responseTemplates={"application/json": json.dumps(payload)})

    # The front: an HTTP integration to the backend, its response headers mapped from the body.
    front = ag.create_resource(restApiId=api_id, parentId=root[0], pathPart="front")["id"]
    ag.put_method(restApiId=api_id, resourceId=front, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=front, httpMethod="GET", type="HTTP",
                       integrationHttpMethod="GET", uri=f"{base}/store")
    declared = {f"method.response.header.{h}": False
                for h in ("X-Order-Id", "X-Order-Qty", "X-Whole-Body", "X-Absent-Field")}
    ag.put_method_response(restApiId=api_id, resourceId=front, httpMethod="GET", statusCode="200",
                           responseParameters=declared)
    mapping = {
        "method.response.header.X-Order-Id": "integration.response.body.order.id",
        "method.response.header.X-Order-Qty": "integration.response.body.order.qty",
        "method.response.header.X-Whole-Body": "integration.response.body",
        "method.response.header.X-Absent-Field": "integration.response.body.order.courier",
    }
    ag.put_integration_response(restApiId=api_id, resourceId=front, httpMethod="GET", statusCode="200",
                                selectionPattern="", responseParameters=mapping)
    stored = ag.get_integration_response(restApiId=api_id, resourceId=front, httpMethod="GET",
                                         statusCode="200")["responseParameters"]
    assert stored == mapping, f"GetIntegrationResponse lists mappings {stored!r}, expected {mapping!r}"

    _with_backoff(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    ctx.on_cleanup(_gone_ok(lambda: _with_backoff(lambda: ag.delete_stage(restApiId=api_id, stageName=STAGE)),
                            "NotFoundException"))

    head, text = _first_success(ctx, f"{base}/front")
    assert json.loads(text) == payload, f"the front route passed through body {text[:300]!r}, expected {payload!r}"
    assert head.get("x-order-id") == order_id, (
        f"X-Order-Id is {head.get('x-order-id')!r}, expected the body's order.id {order_id!r}")
    assert head.get("x-order-qty") == "3", f"X-Order-Qty is {head.get('x-order-qty')!r}, expected '3'"
    whole = head.get("x-whole-body")
    assert whole is not None and json.loads(whole) == payload, (
        f"X-Whole-Body is {whole!r}, expected the whole backend body {payload!r}")
    assert head.get("x-absent-field") == "", (
        f"a mapping to a field the body lacks must send the header empty, got {head.get('x-absent-field')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
