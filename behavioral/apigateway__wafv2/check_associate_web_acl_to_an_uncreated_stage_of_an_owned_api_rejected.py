"""associate-web-acl-to-an-uncreated-stage-of-an-owned-api-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-web-acl-to-an-uncreated-stage-of-an-owned-api-rejected"
GROUP = "association"
SERVICES = ["apigateway", "wafv2"]

_SCOPE = "REGIONAL"
_EXPECTED = (
    "WAFNonexistentItemException",
    "AWS WAF couldn’t perform the operation because your resource doesn’t exist.",
)
_SETTLING = frozenset({"WAFUnavailableEntityException", "WAFOptimisticLockException"})


def _visibility() -> dict:
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": "stageassoc"}


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; acceptance fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the association was accepted: {out!r}")


def _settled(fn, budget_s: float = 300.0):
    """fn(), retried with backoff only while WAF cannot see the stage yet."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return fn()


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi with backoff for its account rate; not-found means gone."""
    pause = 2.0
    for _ in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    raise AssertionError(f"REST API {api_id} still throttled after 10 delete attempts")


def _delete_acl(waf, name: str, acl_id: str) -> None:
    """DeleteWebACL once its associations are gone; not-found means gone."""
    pause = 2.0
    for _ in range(10):
        try:
            token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
            waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "WAFNonexistentItemException":
                return
            if code not in _SETTLING | {"WAFAssociatedItemException"}:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"web ACL {name!r} not deleted after 10 attempts")


def _disassociate(waf, arn: str) -> None:
    try:
        waf.disassociate_web_acl(ResourceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "WAFNonexistentItemException":
            raise


def _associated(waf, acl_arn: str) -> list:
    return waf.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType="API_GATEWAY")[
        "ResourceArns"
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateWebACL refuses the ARN of a stage that the caller's own REST API does not have,
    attaches nothing, and accepts the identical call once that stage is created.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociateWebACL.html
    """
    ag = ctx.client("apigateway")
    waf = ctx.client("wafv2")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-assocapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="live", deploymentId=deployment)
    ctx.on_cleanup(lambda: ag.delete_stage(restApiId=api_id, stageName="live"))

    name = ctx.unique_name("sim2real-xsvc-assocacl-")
    acl = waf.create_web_acl(
        Name=name, Scope=_SCOPE, DefaultAction={"Allow": {}}, VisibilityConfig=_visibility(),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    ctx.on_cleanup(lambda: _delete_acl(waf, name, acl["Id"]))

    prefix = f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/"
    live_arn, ghost_arn = prefix + "live", prefix + "ghost"

    _settled(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=live_arn))
    ctx.on_cleanup(lambda: _disassociate(waf, live_arn))
    bound = waf.get_web_acl_for_resource(ResourceArn=live_arn)["WebACL"]["ARN"]
    assert bound == acl["ARN"], "GetWebACLForResource on the live stage names another web ACL"

    got = _refused(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=ghost_arn))
    assert got == _EXPECTED, f"associating an uncreated stage answered {got!r}"
    listed = _associated(waf, acl["ARN"])
    assert ghost_arn not in listed, "the refused stage is listed as associated with the web ACL"
    assert live_arn in listed, "the live stage dropped out of the web ACL's associations"

    ag.create_stage(restApiId=api_id, stageName="ghost", deploymentId=deployment)
    ctx.on_cleanup(lambda: ag.delete_stage(restApiId=api_id, stageName="ghost"))
    _settled(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=ghost_arn))
    ctx.on_cleanup(lambda: _disassociate(waf, ghost_arn))
    now_bound = waf.get_web_acl_for_resource(ResourceArn=ghost_arn)["WebACL"]["ARN"]
    assert now_bound == acl["ARN"], "the stage created later is not bound to the web ACL"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
