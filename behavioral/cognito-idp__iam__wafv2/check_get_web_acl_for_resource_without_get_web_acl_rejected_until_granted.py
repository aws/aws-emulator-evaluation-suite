"""get-web-acl-for-resource-without-get-web-acl-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-web-acl-for-resource-without-get-web-acl-rejected-until-granted"
GROUP = "identity-policy"
SERVICES = ["cognito-idp", "iam", "wafv2"]

_SCOPE = "REGIONAL"
_SESSION = "acl-lookup"
# Refusals a new role, grant or web ACL gives until it propagates.
_SETTLING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException",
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


def _settled(fn, what: str):
    """Call ``fn`` until it is admitted, waiting out propagation of new grants and resources."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING:
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetWebACLForResource on a user pool also needs wafv2:GetWebACL on the web ACL it returns:
    without it the lookup is refused naming that action; granting it returns the attached web ACL.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html
    """
    waf = ctx.client("wafv2")
    cog = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-waf-lookup-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    acl_name = ctx.unique_name("sim2real-xsvc-waf-lookup-acl-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Block": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "sim2realLookupAcl"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]

    def _delete_acl() -> None:
        token = waf.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id)["LockToken"]
        waf.delete_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id, LockToken=token)

    ctx.on_cleanup(_teardown(_delete_acl, "WAFNonexistentItemException"))
    ctx.on_cleanup(lambda: waf.disassociate_web_acl(ResourceArn=pool_arn))
    _settled(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pool_arn),
             "AssociateWebACL on the user pool")

    # Positive control: a caller holding every permission reads the attachment back.
    seen = None
    for _ in range(20):
        seen = waf.get_web_acl_for_resource(ResourceArn=pool_arn).get("WebACL")
        if seen and seen["ARN"] == acl_arn:
            break
        time.sleep(2)
    assert seen and seen["ARN"] == acl_arn, "the user pool never reported its web ACL to the creator"

    role = ctx.unique_name("sim2real-xsvc-waf-lookup-")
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
    lookup_only = {
        "Version": "2012-10-17",
        "Statement": [
            # WAF authorizes the lookup itself against every regional web ACL, not the one found.
            {"Effect": "Allow", "Action": "wafv2:GetWebACLForResource",
             "Resource": f"{acl_arn.split(':regional/')[0]}:regional/webacl/*/*"},
            {"Effect": "Allow", "Action": "cognito-idp:GetWebACLForResource",
             "Resource": pool_arn},
            {"Effect": "Allow", "Action": "wafv2:ListWebACLs", "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="lookup-only",
                        PolicyDocument=json.dumps(lookup_only))

    creds = _settled(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole on the new role",
    )
    as_role = ctx.client("wafv2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    # The role's grant is in effect before the lookup is graded.
    _settled(lambda: as_role.list_web_acls(Scope=_SCOPE, Limit=1), "ListWebACLs under the grant")

    code, message = _refusal(lambda: as_role.get_web_acl_for_resource(ResourceArn=pool_arn))
    masked = message.replace(caller, "<caller>").replace(acl_arn, "<web-acl-arn>")
    assert (code, masked) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: wafv2:GetWebACL on resource: "
        "<web-acl-arn> because no identity-based policy allows the wafv2:GetWebACL action",
    ), (
        f"the lookup without wafv2:GetWebACL was refused as {code!r}: {masked!r}"
    )

    read_acl = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "wafv2:GetWebACL", "Resource": acl_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="read-acl", PolicyDocument=json.dumps(read_acl))
    found = _settled(lambda: as_role.get_web_acl_for_resource(ResourceArn=pool_arn),
                     "GetWebACLForResource with wafv2:GetWebACL granted").get("WebACL")
    assert found and found["ARN"] == acl_arn and found["Name"] == acl_name, (
        f"the granted lookup named {found and found.get('Name')!r}, expected the check web ACL"
    )
    assert "Block" in found["DefaultAction"], (
        f"the granted lookup returned default action {found['DefaultAction']!r}, expected Block"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
