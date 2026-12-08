"""create-resource-reported-id-and-path-route-stage-requests."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-reported-id-and-path-route-stage-requests"
GROUP = "resources"
SERVICES = ["apigateway"]

# A new stage can answer from its previous state for a short while after the deployment.
_STAGE_LIVE_WAIT_S = 120.0

# The integration response echoes which resource API Gateway routed the call to.
_ROUTED_TEMPLATE = (
    '{"routedId": "$context.resourceId", "routedPath": "$context.resourcePath", '
    '"orderParam": "$input.params(\'orderId\')"}'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _throttled(fn, *, attempts: int = 8):
    """Call ``fn``, backing off on TooManyRequestsException up to ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _serve_mock_get(ag, api_id: str, resource_id: str) -> None:
    """Attach a GET whose MOCK integration answers 200 with the routing context."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": _ROUTED_TEMPLATE})


def _routed(ctx, url: str) -> dict:
    """The JSON body of the first 200 the stage serves for ``url``, within the live-stage bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(_STAGE_LIVE_WAIT_S, (left - 30.0) if left else _STAGE_LIVE_WAIT_S)
    while True:
        resp = requests.get(url, verify=ctx.http_verify, timeout=15)
        if resp.status_code == 200:
            return json.loads(resp.text)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url!r} never answered 200; last status {resp.status_code} "
                f"body {resp.text[:200]!r}"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateResource reports id, parentId, pathPart and the full path of each nested resource, and a
    deployed stage routes a request on that path to exactly that resource id.
    """
    ag = ctx.client("apigateway")
    api = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-res-path-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(_teardown(
        lambda: _throttled(lambda: ag.delete_rest_api(restApiId=api_id)), "NotFoundException"))
    root_id = api["rootResourceId"]

    chain = [("orders", "/orders"), ("{orderId}", "/orders/{orderId}"),
             ("lines", "/orders/{orderId}/lines")]
    created = []
    parent = root_id
    for part, want_path in chain:
        res = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)
        assert res["parentId"] == parent, (
            f"CreateResource {part!r} reported parentId {res['parentId']!r}, expected the id it "
            f"was created under"
        )
        assert res["pathPart"] == part, f"expected pathPart {part!r}, got {res['pathPart']!r}"
        assert res["path"] == want_path, f"expected path {want_path!r}, got {res['path']!r}"
        assert res["id"] and res["id"] not in {root_id, *(r["id"] for r in created)}, (
            f"CreateResource {part!r} reported an id that is empty or already in use: "
            f"{res['id']!r}"
        )
        created.append(res)
        parent = res["id"]

    listed = {
        r["id"]: r
        for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
        for r in page["items"]
    }
    for res in created:
        seen = listed.get(res["id"])
        assert seen is not None, f"GetResources does not list the resource at {res['path']!r}"
        assert (seen["parentId"], seen["pathPart"], seen["path"]) == (
            res["parentId"], res["pathPart"], res["path"]), (
            f"GetResources reports {seen!r} for the resource CreateResource reported as {res!r}"
        )

    orders, _, lines = created
    _serve_mock_get(ag, api_id, orders["id"])
    _serve_mock_get(ag, api_id, lines["id"])
    _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName="live"))
    base = ctx.api_url(api_id, "live")

    deep = _routed(ctx, f"{base}/orders/ord-417/lines")
    assert deep == {"routedId": lines["id"], "routedPath": lines["path"],
                    "orderParam": "ord-417"}, (
        f"a GET on /orders/ord-417/lines was routed as {deep!r}; expected the id and path "
        f"CreateResource reported for it and orderId 'ord-417'"
    )
    shallow = _routed(ctx, f"{base}/orders")
    assert shallow == {"routedId": orders["id"], "routedPath": "/orders", "orderParam": ""}, (
        f"a GET on /orders was routed as {shallow!r}; expected the id CreateResource reported "
        f"for /orders"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
