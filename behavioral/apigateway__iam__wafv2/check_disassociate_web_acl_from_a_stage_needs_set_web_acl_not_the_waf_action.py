"""disassociate-web-acl-from-a-stage-needs-set-web-acl-not-the-waf-action."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-web-acl-from-a-stage-needs-set-web-acl-not-the-waf-action"
GROUP = "identity-policy"
SERVICES = ["apigateway", "iam", "wafv2"]

_SCOPE = "REGIONAL"
_STAGE = "live"
# Refusals a new role, grant or web ACL gives until it propagates.
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException",
                "WAFUnavailableEntityException")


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_admitted(fn, what: str):
    """Call ``fn`` until it is admitted: new roles, grants and web ACLs take a moment to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING:
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _protecting(waf, stage_arn: str, want: str | None) -> None:
    """GetWebACLForResource on the stage, polled until it names ``want`` (None: no web ACL)."""
    got = None
    for _ in range(20):
        acl = waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL")
        got = acl["ARN"] if acl else None
        if got == want:
            return
        time.sleep(2)
    raise AssertionError(f"the stage's web ACL stayed {'set' if got else 'unset'}, "
                         f"expected {'the check web ACL' if want else 'none'}")


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role_client(ctx, iam, sts, label: str, statements: list[dict]):
    """A wafv2 client signed as a new role holding only ``statements``, and the caller ARN."""
    role = ctx.unique_name(f"sim2real-xsvc-waf-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName=label, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    creds = _until_admitted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=label)["Credentials"],
        f"AssumeRole on the {label} role",
    )
    client = ctx.client("wafv2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return client, f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{label}"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Detaching a web ACL from a REST API stage is authorized by apigateway:SetWebACL: a role
    holding only wafv2:DisassociateWebACL is refused and the stage stays protected; one holding only SetWebACL detaches it.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html
    """
    waf = ctx.client("wafv2")
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-waf-stage-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = apigw.get_resources(restApiId=api_id)["items"][0]["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    acl_name = ctx.unique_name("sim2real-xsvc-waf-stage-acl-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "sim2realStageAcl"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]
    partition = acl_arn.split(":")[1]
    stage_arn = f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}/stages/{_STAGE}"

    def _delete_acl() -> None:
        token = waf.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id, LockToken=token)

    ctx.on_cleanup(_teardown(_delete_acl, "WAFNonexistentItemException"))
    ctx.on_cleanup(lambda: waf.disassociate_web_acl(ResourceArn=stage_arn))

    _until_admitted(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=stage_arn),
                    "AssociateWebACL on the stage")
    _protecting(waf, stage_arn, acl_arn)

    read_acl = {"Effect": "Allow", "Action": "wafv2:GetWebACL", "Resource": acl_arn}
    waf_side, waf_caller = _role_client(ctx, iam, sts, "waf-detach", [
        read_acl, {"Effect": "Allow", "Action": "wafv2:DisassociateWebACL", "Resource": "*"},
    ])
    stage_side, _ = _role_client(ctx, iam, sts, "stage-detach", [
        read_acl, {"Effect": "Allow", "Action": "apigateway:SetWebACL", "Resource": stage_arn},
    ])
    # Each role's grant is in effect before it detaches anything.
    for client in (waf_side, stage_side):
        _until_admitted(lambda c=client: c.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id),
                        "GetWebACL under the role's grant")

    code, message = _refusal(lambda: waf_side.disassociate_web_acl(ResourceArn=stage_arn))
    masked = message.replace(waf_caller, "<caller>").replace(stage_arn, "<stage-arn>")
    assert (code, masked) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: apigateway:SetWebACL on resource: "
        "<stage-arn> because no identity-based policy allows the apigateway:SetWebACL action",
    ), (
        f"the WAF-only role's detach was refused as {code!r}: {masked!r}"
    )
    still = waf.get_web_acl_for_resource(ResourceArn=stage_arn).get("WebACL")
    assert still is not None and still["ARN"] == acl_arn, (
        "the refused detach still removed the stage's web ACL"
    )

    _until_admitted(lambda: stage_side.disassociate_web_acl(ResourceArn=stage_arn),
                    "DisassociateWebACL holding only apigateway:SetWebACL")
    _protecting(waf, stage_arn, None)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
