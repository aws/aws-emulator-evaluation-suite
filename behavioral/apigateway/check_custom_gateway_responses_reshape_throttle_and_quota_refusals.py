"""custom-gateway-responses-reshape-throttle-and-quota-refusals."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-gateway-responses-reshape-throttle-and-quota-refusals"
GROUP = "gateway-responses"
SERVICES = ["apigateway"]

_TEMPLATE = '{"refusal":"%s","type":"$context.error.responseType","detail":$context.error.messageString}'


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


def _mock(apigw, api_id, parent, part, keyed=False):
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET",
                     authorizationType="NONE", apiKeyRequired=keyed)
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"at": part})})


def _call(ctx, url, key=None):
    headers = {"x-api-key": key} if key else {}
    r = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.headers.get("x-refusal"), r.text


def _settled(ctx, url, want, key=None, runs=4):
    """Poll until ``runs`` consecutive calls answer ``want``; RAISES with the last answer."""
    deadline = time.monotonic() + 240
    streak, last = 0, None
    while streak < runs:
        last = _call(ctx, url, key)
        streak = streak + 1 if last == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"{url.rsplit('/', 1)[-1]}: never {runs} x {want!r}; last {last!r}")
            time.sleep(1 if streak else 2)
    return last


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Customized THROTTLED and QUOTA_EXCEEDED gateway responses replace the status, add the
    header and render the body template, $context.error fields included, for a stage-throttled
    method and an exhausted usage-plan quota; uncustomized types keep their default answer.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/supported-gateway-response-types.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-gwresp-"),
                                   description="sim2real custom gateway responses",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    for part, keyed in (("open", False), ("shed", False), ("metered", True)):
        _mock(apigw, api_id, root, part, keyed)
    for kind, status in (("THROTTLED", "503"), ("QUOTA_EXCEEDED", "402")):
        apigw.put_gateway_response(
            restApiId=api_id, responseType=kind, statusCode=status,
            responseParameters={"gatewayresponse.header.x-refusal": f"'{kind.lower()}'"},
            responseTemplates={"application/json": _TEMPLATE % kind.lower()},
        )
    stage = "shaped"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage)))
    apigw.update_stage(restApiId=api_id, stageName=stage, patchOperations=[
        {"op": "replace", "path": "/~1shed/GET/throttling/rateLimit", "value": "0"},
        {"op": "replace", "path": "/~1shed/GET/throttling/burstLimit", "value": "0"},
    ])
    key = apigw.create_api_key(name=ctx.unique_name("sim2real-gwkey-"), enabled=True,
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_api_key(apiKey=key["id"])))
    plan_id = apigw.create_usage_plan(
        name=ctx.unique_name("sim2real-gwplan-"), tags={"sim2real": CHECK},
        quota={"limit": 1, "period": "DAY"}, apiStages=[{"apiId": api_id, "stage": stage}],
    )["id"]
    ctx.on_cleanup(lambda: _drop_plan(apigw, plan_id, api_id, stage))
    apigw.create_usage_plan_key(usagePlanId=plan_id, keyId=key["id"], keyType="API_KEY")

    base = ctx.api_url(api_id, stage)
    _settled(ctx, f"{base}/open", (200, None, json.dumps({"at": "open"})))

    throttled = _settled(ctx, f"{base}/shed", (503, "throttled", json.dumps(
        {"refusal": "throttled", "type": "THROTTLED", "detail": "Too Many Requests"},
        separators=(",", ":"))))
    assert throttled[0] == 503, f"the throttled method answered {throttled!r}"

    # The quota of one request a day: the first keyed call that reaches a node holding the key
    # is served, and every later call is refused with the customized QUOTA_EXCEEDED answer.
    deadline = time.monotonic() + 240
    while True:
        first = _call(ctx, f"{base}/metered", key["value"])
        if first[0] != 403:
            break
        assert time.monotonic() < deadline, f"the key never reached the stage; last {first!r}"
        time.sleep(2)
    assert first == (200, None, json.dumps({"at": "metered"})), (
        f"the first keyed call answered {first!r}; expected it to be served"
    )
    quota = _settled(ctx, f"{base}/metered", (402, "quota_exceeded", json.dumps(
        {"refusal": "quota_exceeded", "type": "QUOTA_EXCEEDED", "detail": "Limit Exceeded"},
        separators=(",", ":"))), key=key["value"])
    assert quota[0] == 402, f"the exhausted quota answered {quota!r}"

    # An uncustomized type keeps its default status and body, without the custom header.
    missing = _call(ctx, f"{base}/nowhere")
    assert missing == (403, None, '{"message":"Missing Authentication Token"}'), (
        f"an unmapped path answered {missing!r}"
    )
    stored = apigw.get_gateway_response(restApiId=api_id, responseType="THROTTLED")
    assert (stored["statusCode"], stored["defaultResponse"]) == ("503", False), (
        f"GetGatewayResponse(THROTTLED) holds {stored['statusCode']!r} default={stored['defaultResponse']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
