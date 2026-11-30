"""associate-web-acl-rejects-a-cloudfront-scope-acl-for-a-regional-resource."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-web-acl-rejects-a-cloudfront-scope-acl-for-a-regional-resource"
GROUP = "overly-permissive"
SERVICES = ["apigateway", "wafv2"]

_ASSOCIATION_RETRY_BUDGET_S = 240.0
_POLL_S = 2.0


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the ClientError fn() raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _waf(ctx, scope: str):
    """A WAFv2 client for ``scope``: CLOUDFRONT-scope web ACLs are managed only in us-east-1."""
    return ctx.client("wafv2", region="us-east-1") if scope == "CLOUDFRONT" else ctx.client("wafv2")


def _delete_acl(waf, summary: dict, scope: str) -> None:
    token = waf.get_web_acl(Name=summary["Name"], Scope=scope, Id=summary["Id"])["LockToken"]
    waf.delete_web_acl(Name=summary["Name"], Scope=scope, Id=summary["Id"], LockToken=token)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """AssociateWebACL rejects a CLOUDFRONT-scope web ACL ARN for a REGIONAL resource and leaves
    it unassociated, while a REGIONAL-scope ACL on the same stage associates and reads back.

    Reference: https://docs.aws.amazon.com/waf/latest/APIReference/API_AssociateWebACL.html
    """
    waf_regional = ctx.client("wafv2")
    waf_east = _waf(ctx, "CLOUDFRONT")

    stage_arn = _rest_api_with_mock_stage(ctx)

    cf_acl = waf_east.create_web_acl(
        Name=ctx.unique_name("sim2real-wafscope-cf-"),
        Scope="CLOUDFRONT",
        DefaultAction={"Allow": {}},
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": _metric_name(ctx, "CfAcl"),
        },
        Tags=[{"Key": "sim2real", "Value": "apigateway__cloudwatch__wafv2"}],
    )["Summary"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_acl(waf_east, cf_acl, "CLOUDFRONT"), "WAFNonexistentItemException"
    ))

    code, message = _error(lambda: waf_regional.associate_web_acl(
        WebACLArn=cf_acl["ARN"], ResourceArn=stage_arn,
    ))
    expected_message = (
        "Error reason: The ARN isn't valid. A valid ARN begins with arn: and includes other "
        f"information separated by colons or slashes., field: RESOURCE_ARN, parameter: {cf_acl['ARN']}"
    )
    assert (code, message) == ("WAFInvalidParameterException", expected_message), (
        f"AssociateWebACL with a CLOUDFRONT-scope web ACL ARN against the REGIONAL stage returned "
        f"{(code, message)!r}, expected {('WAFInvalidParameterException', expected_message)!r}"
    )

    # The refusal leaves no association behind.
    unassociated = waf_regional.get_web_acl_for_resource(ResourceArn=stage_arn)
    assert "WebACL" not in unassociated, (
        f"GetWebACLForResource after the rejected associate returned "
        f"{unassociated.get('WebACL')!r}, expected no 'WebACL' key (no web ACL associated)"
    )

    # Positive control: a REGIONAL-scope ACL associates with the same stage and reads back.
    regional_acl = waf_regional.create_web_acl(
        Name=ctx.unique_name("sim2real-wafscope-reg-"),
        Scope="REGIONAL",
        DefaultAction={"Allow": {}},
        VisibilityConfig={
            "SampledRequestsEnabled": False,
            "CloudWatchMetricsEnabled": False,
            "MetricName": _metric_name(ctx, "Acl"),
        },
        Tags=[{"Key": "sim2real", "Value": "apigateway__cloudwatch__wafv2"}],
    )["Summary"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_acl(waf_regional, regional_acl, "REGIONAL"), "WAFNonexistentItemException"
    ))
    _associate_with_retry(
        ctx, waf_regional, regional_acl["ARN"], stage_arn,
        timeout_s=_budget_s(ctx, _ASSOCIATION_RETRY_BUDGET_S), interval_s=_POLL_S,
    )
    ctx.on_cleanup(_teardown(
        lambda: waf_regional.disassociate_web_acl(ResourceArn=stage_arn), "WAFNonexistentItemException"
    ))

    associated = waf_regional.get_web_acl_for_resource(ResourceArn=stage_arn)["WebACL"]
    assert (associated["ARN"], associated["Name"]) == (regional_acl["ARN"], regional_acl["Name"]), (
        f"GetWebACLForResource returned {(associated['ARN'], associated['Name'])!r}, expected the "
        f"REGIONAL-scope ACL {(regional_acl['ARN'], regional_acl['Name'])!r}"
    )


def _metric_name(ctx, label: str) -> str:
    """A WAF MetricName accepts only alphanumerics, hyphen and underscore, max 128."""
    raw = ctx.unique_name(f"sim2realWafScope{label}")
    return "".join(c for c in raw if c.isalnum() or c in "-_")[:128]


def _rest_api_with_mock_stage(ctx) -> str:
    """The stage ARN of a REST API with MOCK integrations deployed to one stage.

    Invocation is restricted to the runner's own egress so the stage is not reachable from the open internet.
    """
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-wafscope-api-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "execute-api:Invoke",
                "Resource": "arn:aws:execute-api:*:*:*",
                "Condition": {"IpAddress": {"aws:SourceIp": ctx.ingress_cidrs()}},
            }
        ],
    }
    api_id = apigw.create_rest_api(
        name=name,
        endpointConfiguration={"types": ["REGIONAL"]},
        policy=json.dumps(policy),
        tags={"sim2real": "apigateway__cloudwatch__wafv2"},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    proxy = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{proxy+}")["id"]
    for resource_id in (root, proxy):
        apigw.put_method(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="ANY",
            authorizationType="NONE",
        )
        apigw.put_integration(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="ANY",
            type="MOCK",
            requestTemplates={"application/json": '{"statusCode": 200}'},
        )
        apigw.put_method_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="ANY",
            statusCode="200",
            responseModels={"application/json": "Empty"},
        )
        apigw.put_integration_response(
            restApiId=api_id,
            resourceId=resource_id,
            httpMethod="ANY",
            statusCode="200",
            responseTemplates={"application/json": '{"ok": true}'},
        )

    stage = "prod"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    return f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}/stages/{stage}"


def _associate_with_retry(
    ctx, wafv2, web_acl_arn: str, resource_arn: str, *, timeout_s: float, interval_s: float
) -> None:
    """Retry AssociateWebACL on WAFUnavailableEntityException until the deadline; re-raise on timeout."""
    deadline = time.monotonic() + timeout_s
    last_exc: ClientError | None = None
    while time.monotonic() < deadline:
        try:
            wafv2.associate_web_acl(WebACLArn=web_acl_arn, ResourceArn=resource_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "WAFUnavailableEntityException":
                raise
            last_exc = exc
            time.sleep(interval_s)
    if _budget_spent(ctx):
        raise TimeoutError(
            "AssociateWebACL past WAFUnavailableEntityException: the run budget ended first; not graded"
        )
    raise last_exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
