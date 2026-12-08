"""braced-path-part-routes-any-single-segment-beside-a-literal-sibling."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "braced-path-part-routes-any-single-segment-beside-a-literal-sibling"
GROUP = "resources"
SERVICES = ["apigateway"]

_STAGE = "v1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mock_get(ag, api_id: str, resource_id: str, template: str) -> None:
    """A MOCK GET whose 200 body is rendered from ``template``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": template},
    )


def _get(ctx, url: str) -> tuple[int, str]:
    resp = requests.get(url, timeout=15, verify=ctx.http_verify)
    return resp.status_code, resp.text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A pathPart in braces is a path parameter: it serves any one segment and binds its value,
    a literal sibling still wins its own segment, and a two-segment path matches no resource.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-brace-route-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    items = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="items")
    param = ag.create_resource(restApiId=api_id, parentId=items["id"], pathPart="{itemId}")
    assert (param["pathPart"], param["path"]) == ("{itemId}", "/items/{itemId}"), (
        f"the braced resource answered pathPart {param['pathPart']!r} and path {param['path']!r}"
    )
    literal = ag.create_resource(restApiId=api_id, parentId=items["id"], pathPart="featured")
    assert literal["path"] == "/items/featured", f"the literal resource path was {literal['path']!r}"

    _mock_get(ag, api_id, param["id"],
              '{"route": "param", "itemId": "$input.params(\'itemId\')", '
              '"resourcePath": "$context.resourcePath"}')
    _mock_get(ag, api_id, literal["id"],
              '{"route": "literal", "resourcePath": "$context.resourcePath"}')
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = f"{ctx.api_url(api_id, _STAGE)}/items"

    # A new API's host and stage take a moment to serve; the literal route is the readiness signal.
    deadline = time.monotonic() + 120
    while True:
        try:
            status, text = _get(ctx, f"{base}/featured")
        except requests.exceptions.ConnectionError as exc:
            status, text = 0, f"no connection yet: {type(exc).__name__}"
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == 200, f"GET /items/featured answered {status}: {text[:200]!r}"
    assert json.loads(text) == {"route": "literal", "resourcePath": "/items/featured"}, (
        f"the literal sibling was not chosen for its own segment: {text[:200]!r}"
    )

    for value in ("sku-41", "featured-not"):
        status, text = _get(ctx, f"{base}/{value}")
        assert status == 200, f"GET /items/{value} answered {status}: {text[:200]!r}"
        body = json.loads(text)
        assert body == {"route": "param", "itemId": value, "resourcePath": "/items/{itemId}"}, (
            f"GET /items/{value} did not bind the path parameter: {body!r}"
        )

    status, text = _get(ctx, f"{base}/sku-41/extra")
    assert status == 403, f"GET /items/sku-41/extra answered {status}, expected 403: {text[:200]!r}"
    assert json.loads(text) == {"message": "Missing Authentication Token"}, (
        f"a path deeper than the parameter matched something: {text[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
