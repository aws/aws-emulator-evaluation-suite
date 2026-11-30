"""agreement-resource-tree-exposes-get-only-on-the-path-template."""
from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agreement-resource-tree-exposes-get-only-on-the-path-template"
GROUP = "resource-model"
SERVICES = ["apigateway"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetResources lists `/`, `/data-agreements` and its `{agreementId}` template, where only the
    template carries resourceMethods {"GET": {}}; GetMethod and GetStage return the AWS_IAM, MOCK
    and stage defaults of what was built."""
    ag = ctx.client("apigateway")
    est = _estate(ctx)
    tree = {r["path"]: r for r in _resources(ag, est["api_id"])}
    assert sorted(tree) == ["/", "/data-agreements", "/data-agreements/{agreementId}"], (
        f"the tree lists {sorted(tree)!r}")
    child = tree["/data-agreements/{agreementId}"]
    assert (child["id"], child["parentId"], child["pathPart"]) == (
        est["child_id"], est["parent_id"], "{agreementId}"), f"the template resource reads {child!r}"
    assert child.get("resourceMethods") == {"GET": {}}, f"the template's methods are {child.get('resourceMethods')!r}"
    # The root and parent omit resourceMethods entirely rather than returning an empty map.
    for path in ("/", "/data-agreements"):
        assert "resourceMethods" not in tree[path], f"{path} carries methods {tree[path]!r}"
    assert "parentId" not in tree["/"], f"the root has a parent: {tree['/']!r}"

    method = ag.get_method(restApiId=est["api_id"], resourceId=est["child_id"], httpMethod="GET")
    assert (method["httpMethod"], method["authorizationType"], method["apiKeyRequired"]) == (
        "GET", "AWS_IAM", False), f"the method reads {method!r}"
    assert "authorizerId" not in method, f"an IAM method has an authorizerId: {method['authorizerId']!r}"
    integ = method["methodIntegration"]
    assert (integ["type"], integ["passthroughBehavior"], integ["timeoutInMillis"]) == (
        "MOCK", "WHEN_NO_MATCH", 29000), f"the integration defaults read {integ!r}"

    stage = ag.get_stage(restApiId=est["api_id"], stageName=_STAGE)
    assert stage["deploymentId"] == est["deployment_id"], f"stage beta points at {stage['deploymentId']!r}"
    assert (stage["cacheClusterEnabled"], stage["tracingEnabled"], stage["methodSettings"]) == (
        False, False, {}), f"stage beta's defaults read {stage!r}"


#: A REST API /data-agreements/{agreementId} with ONE method, GET, authorized AWS_IAM, deployed to
#: stage "beta". The integration is MOCK: the check covers API Gateway's resource/method model only.
_STAGE = "beta"


def _estate(ctx) -> dict:
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-agr-api-"),
                                description="Data agreement service API (carved)",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(ag, api_id))
    root_id = next(r["id"] for r in _resources(ag, api_id) if r["path"] == "/")
    parent_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="data-agreements")["id"]
    child_id = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart="{agreementId}")["id"]
    ag.put_method(restApiId=api_id, resourceId=child_id, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=child_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment_id = ag.create_deployment(restApiId=api_id, stageName=_STAGE)["id"]
    return {"api_id": api_id, "root_id": root_id, "parent_id": parent_id, "child_id": child_id,
            "deployment_id": deployment_id}


def _resources(ag, api_id: str) -> list:
    return [r for page in ag.get_paginator("get_resources").paginate(restApiId=api_id)
            for r in page["items"]]


def _delete_rest_api(ag, api_id: str, budget_s: float = 150.0) -> None:
    """DeleteRestApi is rate-limited per ACCOUNT; retry within a bound and say so on a leak."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise RuntimeError(f"rest api {api_id} not deleted: {code}") from exc
        time.sleep(10)


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; a success is a distinct, non-code value."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    return ("<succeeded>", None)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
