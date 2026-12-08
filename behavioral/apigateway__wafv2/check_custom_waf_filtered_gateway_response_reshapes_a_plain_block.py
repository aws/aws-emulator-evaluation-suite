"""custom-waf-filtered-gateway-response-reshapes-a-plain-block."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-waf-filtered-gateway-response-reshapes-a-plain-block"
GROUP = "gateway-responses"
SERVICES = ["apigateway", "wafv2"]

_SHAPED = json.dumps({"refusal": "waf", "type": "WAF_FILTERED", "detail": "Forbidden"},
                     separators=(",", ":"))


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


def _drop_acl(waf, name, acl_id):
    """Delete the web ACL with a fresh lock token, waiting out its disassociation."""
    pause = 2.0
    for attempt in range(10):
        try:
            token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in ("WAFAssociatedItemException", "WAFOptimisticLockException") or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _disassociate(waf, stage_arn):
    try:
        waf.disassociate_web_acl(ResourceArn=stage_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _mock(apigw, api_id, parent, part):
    rid = apigw.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"at": part})})


def _call(ctx, url, flagged):
    headers = {"x-screen": "flagged"} if flagged else {}
    r = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify)
    return r.status_code, r.headers.get("x-refusal"), r.text


def _settled(ctx, url, want, flagged, runs=4, budget_s=300):
    """Poll until ``runs`` consecutive calls answer ``want``: an association reaches the stage's
    nodes unevenly. RAISES with the last answer."""
    deadline = time.monotonic() + budget_s
    streak, last = 0, None
    while streak < runs:
        last = _call(ctx, url, flagged)
        streak = streak + 1 if last == want else 0
        if streak < runs:
            if time.monotonic() > deadline:
                raise AssertionError(f"never {runs} x {want!r}; last {last!r}")
            time.sleep(1 if streak else 2)
    return last


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A web ACL's plain Block on a REST stage is answered with the API's customized WAF_FILTERED
    gateway response (status, header and body), while unflagged requests are served by the
    integration on the same stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/supported-gateway-response-types.html
    """
    apigw, waf = ctx.client("apigateway"), ctx.client("wafv2")
    api_id = apigw.create_rest_api(name=ctx.unique_name("sim2real-wafshape-"),
                                   description="sim2real WAF_FILTERED response",
                                   endpointConfiguration={"types": ["REGIONAL"]},
                                   tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _mock(apigw, api_id, root, "screened")
    apigw.put_gateway_response(
        restApiId=api_id, responseType="WAF_FILTERED", statusCode="406",
        responseParameters={"gatewayresponse.header.x-refusal": "'waf'"},
        responseTemplates={"application/json": (
            '{"refusal":"waf","type":"$context.error.responseType",'
            '"detail":$context.error.messageString}')},
    )
    stage = "screened"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    url = f"{ctx.api_url(api_id, stage)}/screened"
    served = (200, None, json.dumps({"at": "screened"}))
    _settled(ctx, url, served, flagged=True)

    acl_name = ctx.unique_name("sim2real-wafshape-")
    rule = {
        "Name": "flagged", "Priority": 0, "Action": {"Block": {}},
        "Statement": {"ByteMatchStatement": {
            "SearchString": b"flagged", "FieldToMatch": {"SingleHeader": {"Name": "x-screen"}},
            "TextTransformations": [{"Priority": 0, "Type": "NONE"}],
            "PositionalConstraint": "EXACTLY"}},
        "VisibilityConfig": {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                             "MetricName": "flagged"},
    }
    acl = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Rules=[rule],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "wafshape"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda: _drop_acl(waf, acl_name, acl["Id"]))
    stage_arn = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"
    pause = 2.0
    for attempt in range(10):  # a new stage can be unknown to WAF for a minute or more
        try:
            waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=stage_arn)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    ctx.on_cleanup(lambda: _disassociate(waf, stage_arn))

    blocked = _settled(ctx, url, (406, "waf", _SHAPED), flagged=True)
    assert blocked == (406, "waf", _SHAPED), f"a flagged request answered {blocked!r}"
    clear = _settled(ctx, url, served, flagged=False, runs=3)
    assert clear == served, f"an unflagged request answered {clear!r}"
    stage_acl = apigw.get_stage(restApiId=api_id, stageName=stage).get("webAclArn")
    assert stage_acl == acl["ARN"], "GetStage does not name the associated web ACL"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
