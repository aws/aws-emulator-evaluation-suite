"""curly-bracket-path-part-captures-one-segment-and-deeper-paths-are-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "curly-bracket-path-part-captures-one-segment-and-deeper-paths-are-rejected"
GROUP = "resources"
SERVICES = ["apigateway"]

_TAG = {"sim2real": "curly-bracket-path-part-captures-one-segment"}

_ECHO = '{"itemId": "$input.params(\'itemId\')", "resourcePath": "$context.resourcePath"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _get(ctx, url: str) -> tuple[int, str]:
    resp = requests.get(url, timeout=15, verify=ctx.http_verify)
    return resp.status_code, resp.text


def _first_200(ctx, url: str, budget_s: float = 120.0) -> str:
    """GET ``url`` until the new stage serves it, else raise with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        status, body = _get(ctx, url)
        if status == 200:
            return body
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never answered 200; last {status}: {body[:200]!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A path part written as {itemId} is a path parameter: any single segment routes to it and is
    bound as itemId, while a two-segment path below it matches no resource and is refused 403.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pathparam-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root_id = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    items_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="items")["id"]
    param = apigw.create_resource(restApiId=api_id, parentId=items_id, pathPart="{itemId}")
    assert (param["pathPart"], param["path"]) == ("{itemId}", "/items/{itemId}"), (
        f"created resource has pathPart {param['pathPart']!r}, path {param['path']!r}"
    )
    param_id = param["id"]

    apigw.put_method(restApiId=api_id, resourceId=param_id, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=param_id, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=param_id, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=param_id, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": _ECHO})
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    listed = {r["path"]: r.get("pathPart") for r in apigw.get_resources(restApiId=api_id)["items"]}
    assert listed.get("/items/{itemId}") == "{itemId}", f"GetResources listed {listed!r}"

    base = f"{ctx.rest_api_url(api_id, 'v1')}/items"
    first = json.loads(_first_200(ctx, f"{base}/alpha"))
    assert first == {"itemId": "alpha", "resourcePath": "/items/{itemId}"}, (
        f"/items/alpha rendered {first!r}"
    )
    for segment in ("order-42", "Z9"):
        status, body = _get(ctx, f"{base}/{segment}")
        assert (status, json.loads(body)) == (
            200, {"itemId": segment, "resourcePath": "/items/{itemId}"}
        ), f"/items/{segment}: {status} {body!r}"

    status, body = _get(ctx, f"{base}/alpha/extra")
    assert (status, json.loads(body)) == (403, {"message": "Missing Authentication Token"}), (
        f"/items/alpha/extra: expected 403 Missing Authentication Token, got {status} {body!r}"
    )
    assert "itemId" not in body, f"the two-segment path reached the integration: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
