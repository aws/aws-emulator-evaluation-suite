"""custom-resource-id-without-its-endpoint-url-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-resource-id-without-its-endpoint-url-rejected"
GROUP = "scalable-targets"
SERVICES = ["application-autoscaling"]

_NS = "custom-resource"
_DIM = "custom-resource:ResourceType:Property"
_STAGE = "live"
_DIMENSION_ID = "pool-a"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _deregister(aas, resource_id):
    try:
        aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ObjectNotFoundException":
            raise


def _remove_api(apigw, api_id):
    """DeleteRestApi is rate limited per account: back off on the throttle, a bounded number of times."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))


def _targets(aas, *resource_ids):
    """Registered (ResourceId, MinCapacity, MaxCapacity) rows for the given ids, from one scoped listing."""
    pages = aas.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace=_NS, ResourceIds=list(resource_ids), ScalableDimension=_DIM)
    return sorted((t["ResourceId"], t["MinCapacity"], t["MaxCapacity"])
                  for page in pages for t in page["ScalableTargets"])


def _serve_dimension(ctx, apigw):
    """A REST API stage answering the custom-resource GET and PATCH contract with a fixed capacity of 1."""
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-aas-crurl-"),
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(apigw, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi returned id {api_id!r}, expected 10 [a-z0-9]"
    top = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    dims = apigw.create_resource(restApiId=api_id, parentId=top, pathPart="scalableTargetDimensions")["id"]
    leaf = apigw.create_resource(restApiId=api_id, parentId=dims, pathPart="{scalableTargetDimensionId}")["id"]
    answer = json.dumps({"actualCapacity": 1.0, "desiredCapacity": 1.0, "dimensionName": "Slots",
                         "resourceName": "slot-pool", "scalableTargetDimensionId": _DIMENSION_ID,
                         "scalingStatus": "Successful", "version": "1"})
    for verb in ("GET", "PATCH"):
        apigw.put_method(restApiId=api_id, resourceId=leaf, httpMethod=verb, authorizationType="AWS_IAM")
        apigw.put_integration(restApiId=api_id, resourceId=leaf, httpMethod=verb, type="MOCK",
                              requestTemplates={"application/json": '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod=verb, statusCode="200")
        apigw.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod=verb, statusCode="200",
                                       responseTemplates={"application/json": answer})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return f"{ctx.api_url(api_id, _STAGE)}/scalableTargetDimensions/{_DIMENSION_ID}"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom-resource ResourceId that is not the endpoint URL of the resource is refused
    ValidationException and registers nothing, while the endpoint URL itself registers.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/services-that-can-integrate-custom.html
    """
    apigw = ctx.client("apigateway")
    aas = ctx.client("application-autoscaling")
    endpoint_id = _serve_dimension(ctx, apigw)
    bare_id = f"scalableTargetDimensions/{_DIMENSION_ID}"

    ctx.on_cleanup(lambda r=endpoint_id: _deregister(aas, r))
    # A new stage takes a moment to be served to the service; it answers ValidationException until then.
    for attempt in range(10):
        try:
            aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=endpoint_id, ScalableDimension=_DIM,
                                         MinCapacity=1, MaxCapacity=2)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))
    rows = []
    for _ in range(20):
        rows = _targets(aas, endpoint_id)
        if rows:
            break
        time.sleep(2)
    assert rows == [(endpoint_id, 1, 2)], f"the endpoint URL registered as {rows!r}, expected bounds (1, 2)"

    ctx.on_cleanup(lambda: _deregister(aas, bare_id))
    got = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=bare_id, ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=2))
    expected = ("ValidationException", "Unsupported service namespace, resource type or scalable dimension")
    assert got == expected, f"a ResourceId without its endpoint URL was answered {got!r}, expected {expected!r}"
    # One listing naming both ids: the visible registration is the control for the refused id's absence.
    rows = _targets(aas, bare_id, endpoint_id)
    assert rows == [(endpoint_id, 1, 2)], (
        f"a listing of the refused id and the endpoint URL read {rows!r}, expected only the endpoint URL")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
