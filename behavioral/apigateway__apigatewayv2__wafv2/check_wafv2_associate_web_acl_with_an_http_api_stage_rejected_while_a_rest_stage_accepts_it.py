"""wafv2-associate-web-acl-with-an-http-api-stage-rejected-while-a-rest-stage-accepts-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wafv2-associate-web-acl-with-an-http-api-stage-rejected-while-a-rest-stage-accepts-it"
GROUP = "rejection"
SERVICES = ["apigateway", "apigatewayv2", "wafv2"]

_SCOPE = "REGIONAL"


def _undo(fn, *absent_codes: str):
    """Teardown calling ``fn``; it returns quietly only on the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _patient(fn, code: str, limit: int = 10):
    """Re-send ``fn`` with doubling pauses while it answers ``code``; at most ``limit`` sends."""
    wait = 2.0
    for i in range(limit):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or i == limit - 1:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 60.0)
    raise AssertionError("unreachable")


def _stage_arns(waf, acl_arn: str) -> list[str]:
    """The API Gateway stage ARNs ListResourcesForWebACL reports for the ACL."""
    return waf.list_resources_for_web_acl(WebACLArn=acl_arn,
                                          ResourceType="API_GATEWAY")["ResourceArns"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS WAF protects REST API stages but not HTTP API stages: associating a web ACL with an
    HTTP API stage is refused and lists nothing, while the same ACL attaches to a REST stage.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/what-is-aws-waf.html
    """
    v1 = ctx.client("apigateway")
    v2 = ctx.client("apigatewayv2")
    waf = ctx.client("wafv2")

    http_id = v2.create_api(Name=ctx.unique_name("sim2real-xsvc-httpwaf-"), ProtocolType="HTTP",
                            Tags={"sim2real": CHECK})["ApiId"]
    ctx.on_cleanup(_undo(lambda: v2.delete_api(ApiId=http_id), "NotFoundException"))
    v2.create_route(ApiId=http_id, RouteKey="GET /status", AuthorizationType="AWS_IAM")
    v2.create_stage(ApiId=http_id, StageName="prod", Tags={"sim2real": CHECK})
    http_stage = f"arn:aws:apigateway:{ctx.region}::/apis/{http_id}/stages/prod"

    rest_id = v1.create_rest_api(name=ctx.unique_name("sim2real-xsvc-restwaf-"),
                                 endpointConfiguration={"types": ["REGIONAL"]},
                                 tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_undo(lambda: v1.delete_rest_api(restApiId=rest_id), "NotFoundException"))
    root = next(r["id"] for r in v1.get_resources(restApiId=rest_id)["items"] if r["path"] == "/")
    v1.put_method(restApiId=rest_id, resourceId=root, httpMethod="GET",
                  authorizationType="AWS_IAM")
    v1.put_integration(restApiId=rest_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    v1.create_deployment(restApiId=rest_id, stageName="prod")
    rest_stage = f"arn:aws:apigateway:{ctx.region}::/restapis/{rest_id}/stages/prod"

    name = ctx.unique_name("sim2real-xsvc-httpwaf-")
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
           "MetricName": "httpstageacl"}
    summary = waf.create_web_acl(Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
                                 VisibilityConfig=vis,
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["Summary"]
    acl_id, acl_arn = summary["Id"], summary["ARN"]

    def _drop() -> None:
        lock = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        _patient(lambda: waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=lock),
                 "WAFAssociatedItemException")

    ctx.on_cleanup(_undo(_drop, "WAFNonexistentItemException"))

    code, message = _refusal(lambda: waf.associate_web_acl(WebACLArn=acl_arn,
                                                           ResourceArn=http_stage))
    assert code == "WAFInvalidParameterException", (
        f"associating an HTTP API stage gave code {code!r}, expected WAFInvalidParameterException"
    )
    head = ("Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes "
            "other information separated by colons or slashes., field: RESOURCE_ARN, parameter: ")
    assert message.startswith(head) and message.endswith("/stages/prod"), (
        f"the refusal does not name the RESOURCE_ARN field and the stage: {message!r}"
    )
    assert http_id in message, "the refusal does not name the HTTP API stage it refused"
    listed = _stage_arns(waf, acl_arn)
    assert http_stage not in listed, f"the refused HTTP API stage is listed for the ACL: {listed!r}"

    _patient(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=rest_stage),
             "WAFUnavailableEntityException")
    ctx.on_cleanup(_undo(lambda: waf.disassociate_web_acl(ResourceArn=rest_stage),
                         "WAFNonexistentItemException"))
    listed = _stage_arns(waf, acl_arn)
    assert listed == [rest_stage], (
        f"after attaching the REST stage the ACL must list exactly it, got {len(listed)} ARN(s)"
    )
    bound = (waf.get_web_acl_for_resource(ResourceArn=rest_stage).get("WebACL") or {}).get("ARN")
    assert bound == acl_arn, "GetWebACLForResource does not name the ACL for the REST stage"

    again, _ = _refusal(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=http_stage))
    assert again == code, (
        f"the HTTP API stage refusal changed to {again!r} once a REST stage attached"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
