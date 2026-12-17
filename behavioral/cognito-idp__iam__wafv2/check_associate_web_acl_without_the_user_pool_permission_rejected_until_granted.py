"""associate-web-acl-without-the-user-pool-permission-rejected-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-web-acl-without-the-user-pool-permission-rejected-until-granted"
GROUP = "identity-policy"
SERVICES = ["cognito-idp", "iam", "wafv2"]

_SCOPE = "REGIONAL"
_SESSION = "acl-attacher"
# Refusals a new role, grant or web ACL gives until it propagates.
_RETRYABLE = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException",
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
    """Call ``fn`` until it is admitted: new grants and a new web ACL take a moment to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _RETRYABLE:
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _acl_for(waf, resource_arn: str, want: str | None) -> dict:
    """GetWebACLForResource, polled until it names ``want`` (None: no web ACL)."""
    got = None
    for _ in range(20):
        got = waf.get_web_acl_for_resource(ResourceArn=resource_arn).get("WebACL")
        if (got or {}).get("ARN") == want:
            return got or {}
        time.sleep(2)
    raise AssertionError(f"the user pool's web ACL stayed {got and got.get('ARN')!r}, not {want!r}")


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _delete_acl(waf, name: str, acl_id: str) -> None:
    token = waf.get_web_acl(Name=name, Scope=_SCOPE, Id=acl_id)["LockToken"]
    waf.delete_web_acl(Name=name, Scope=_SCOPE, Id=acl_id, LockToken=token)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateWebACL on a user pool needs cognito-idp:AssociateWebACL as well as the WAF
    action: without it the caller is refused and nothing attaches; granting it lets the same call attach.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html
    """
    waf = ctx.client("wafv2")
    cog = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-waf-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    acl_name = ctx.unique_name("sim2real-xsvc-waf-pool-acl-")
    acl = waf.create_web_acl(
        Name=acl_name, Scope=_SCOPE, DefaultAction={"Allow": {}}, Rules=[],
        VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
                          "MetricName": "sim2realPoolAcl"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    acl_id, acl_arn = acl["Id"], acl["ARN"]
    ctx.on_cleanup(_teardown(lambda: _delete_acl(waf, acl_name, acl_id),
                             "WAFNonexistentItemException"))
    ctx.on_cleanup(lambda: waf.disassociate_web_acl(ResourceArn=pool_arn))

    # Positive control: a caller holding both permissions attaches and detaches this web ACL.
    _until_admitted(lambda: waf.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pool_arn),
                    "AssociateWebACL by the creator")
    _acl_for(waf, pool_arn, acl_arn)
    waf.disassociate_web_acl(ResourceArn=pool_arn)
    _acl_for(waf, pool_arn, None)

    role = ctx.unique_name("sim2real-xsvc-waf-pool-")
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
    waf_only = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["wafv2:AssociateWebACL", "wafv2:GetWebACL"],
             "Resource": acl_arn},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="waf-side", PolicyDocument=json.dumps(waf_only))

    creds = _until_admitted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole on the new role",
    )
    as_role = ctx.client("wafv2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"
    # The WAF-side grant is in effect before the association is attempted.
    _until_admitted(lambda: as_role.get_web_acl(Name=acl_name, Scope=_SCOPE, Id=acl_id),
                    "GetWebACL under the WAF-side grant")

    code, message = _refusal(
        lambda: as_role.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pool_arn)
    )
    # WAF relays the user pool's own refusal; only its request id varies between calls.
    masked = re.sub(r"Request ID: [0-9a-f-]+;", "Request ID: <request-id>;",
                    message.replace(caller, "<caller>").replace(pool_arn, "<user-pool-arn>"))
    assert (code, masked) == (
        "AccessDeniedException",
        "You don't have the permissions that are required to perform this operation. "
        "User: <caller> is not authorized to perform: cognito-idp:AssociateWebACL on resource: "
        "<user-pool-arn> because no identity-based policy allows the "
        "cognito-idp:AssociateWebACL action (Service: AWSCognitoIdentityProviderInternalService; "
        "Status Code: 400; Error Code: NotAuthorizedException; Request ID: <request-id>; "
        "Proxy: null)",
    ), f"the WAF-only role was refused as {code!r}: {masked!r}"
    unattached = waf.get_web_acl_for_resource(ResourceArn=pool_arn).get("WebACL")
    assert unattached is None, (
        f"the refused association still attached web ACL {unattached and unattached.get('Name')!r}"
    )

    pool_side = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cognito-idp:AssociateWebACL",
                       "Resource": pool_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="pool-side", PolicyDocument=json.dumps(pool_side))
    _until_admitted(lambda: as_role.associate_web_acl(WebACLArn=acl_arn, ResourceArn=pool_arn),
                    "AssociateWebACL with both grants")
    attached = _acl_for(waf, pool_arn, acl_arn)
    assert attached["Name"] == acl_name and attached["Id"] == acl_id, (
        f"the user pool is protected by {attached.get('Name')!r}, expected the check's web ACL"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
