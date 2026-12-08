"""usage-plan-method-throttle-applies-to-its-method-only."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-plan-method-throttle-applies-to-its-method-only"
GROUP = "usage-plans"
SERVICES = ["apigateway"]

_SHED = (429, "TooManyRequestsException", '{"message":"Too Many Requests"}')


def _drop_api(apigw, api_id):
    """DeleteRestApi admits one call per 30 s per account; a rate refusal is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"REST API still present after 8 delete attempts (id length {len(api_id)})")


def _gone_ok(undo):
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
    return _run


def _drop_plan(apigw, plan_id, api_id, stage):
    """A plan is deleted only once no stage is associated with it."""
    try:
        apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
            {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{stage}"}])
        apigw.delete_usage_plan(usagePlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _settled(ctx, url, key, want, runs=5):
    """Poll until ``runs`` consecutive calls all answer ``want``: a key association reaches the
    stage's nodes one by one."""
    deadline = time.monotonic() + 240
    streak, last = 0, None
    while streak < runs:
        last = _call(ctx, url, key)
        streak = streak + 1 if last == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"never {runs} consecutive {want!r}; last {last!r}")
            time.sleep(1 if streak else 2)
    return last


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _keyed_mock(apigw, api_id, parent, part):
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"leg": part})})


def _call(ctx, url, key):
    r = requests.get(url, headers={"x-api-key": key}, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.headers.get("x-amzn-ErrorType"), r.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A usage plan's per-method throttle for GET /slow (rate 0, burst 0) sheds that method with
    429 for the plan's key while GET /fast under the same key and plan keeps serving; a throttle
    entry naming a method the API lacks is refused at CreateUsagePlan.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-request-throttling.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-planthrottle-"),
                                   description="sim2real per-method plan throttle",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _keyed_mock(apigw, api_id, root, "slow")
    _keyed_mock(apigw, api_id, root, "fast")
    stage = "metered"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage)))

    # A throttle key that names no method of the API is refused, and no plan is left behind.
    bad_name = ctx.unique_name("sim2real-planbad-")
    refused = _refusal(lambda: apigw.create_usage_plan(
        name=bad_name, tags={"sim2real": CHECK},
        apiStages=[{"apiId": api_id, "stage": stage,
                    "throttle": {"/missing/GET": {"rateLimit": 1.0, "burstLimit": 1}}}]))
    assert refused == ("BadRequestException", "Invalid method {resourcePath: /missing,method: GET} specified"), (
        f"CreateUsagePlan with a throttle on an absent method answered {refused!r}"
    )
    names = [p["name"] for page in apigw.get_paginator("get_usage_plans").paginate()
             for p in page["items"]]
    assert bad_name not in names, "the refused usage plan is listed anyway"

    key = apigw.create_api_key(name=ctx.unique_name("sim2real-plankey-"), enabled=True,
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_api_key(apiKey=key["id"])))
    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-plan-"), tags={"sim2real": CHECK},
        # A method throttle is accepted only beside a plan-wide one.
        throttle={"rateLimit": 50.0, "burstLimit": 20},
        apiStages=[{"apiId": api_id, "stage": stage,
                    "throttle": {"/slow/GET": {"rateLimit": 0.0, "burstLimit": 0}}}],
    )["id"]
    ctx.on_cleanup(lambda: _drop_plan(apigw, plan_id, api_id, stage))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key["id"], keyType="API_KEY")
    stored = apigw.get_usage_plan(usagePlanId=plan_id)["apiStages"]
    assert [s.get("throttle") for s in stored] == [{"/slow/GET": {"burstLimit": 0, "rateLimit": 0.0}}], (
        f"GetUsagePlan holds stage throttles {[s.get('throttle') for s in stored]!r}"
    )

    base = ctx.api_url(api_id, stage)
    served = (200, None, json.dumps({"leg": "fast"}))
    _settled(ctx, f"{base}/fast", key["value"], served)
    # Both legs are polled to their settled answer under the same key and plan.
    slow = _settled(ctx, f"{base}/slow", key["value"], _SHED)
    assert slow == _SHED, f"GET /slow answered {slow!r}, expected {_SHED!r}"
    fast = _settled(ctx, f"{base}/fast", key["value"], served)
    assert fast == served, f"GET /fast after /slow was shed answered {fast!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
