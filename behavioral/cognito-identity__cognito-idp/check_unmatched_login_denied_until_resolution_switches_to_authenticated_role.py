"""unmatched-login-denied-until-resolution-switches-to-authenticated-role."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unmatched-login-denied-until-resolution-switches-to-authenticated-role"
GROUP = "role-mapping"
SERVICES = ["cognito-identity", "cognito-idp"]

_PASSWORD = "Wq4$tN8@hJs3eB"
#: A role created moments earlier is not yet assumable by STS; first use retries on this code.
_TRUST_NOT_READY = "InvalidIdentityPoolConfigurationException"


def _gone(undo, *codes):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _make_role(ctx, iam, label, identity_pool_id):
    """A role only authenticated identities of this identity pool may assume; returns its name."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "cognito-identity.amazonaws.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {"cognito-identity.amazonaws.com:aud": identity_pool_id},
                "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": "authenticated"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _sign_in(idp, pool_id, client_id, username, attributes):
    """Create a confirmed user with ``attributes`` and return its ID token."""
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, UserAttributes=attributes, MessageAction="SUPPRESS",
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True,
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    return auth["AuthenticationResult"]["IdToken"]


def _vended_role(ctx, ci, identity_id, logins, also_wait=()):
    """The role name of the session GetCredentialsForIdentity vends, read back through STS.

    ``also_wait`` names refusals that mean a mapping change has not reached this identity yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            creds = ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if (code != _TRUST_NOT_READY and code not in also_wait) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    c = creds["Credentials"]
    sts = ctx.client("sts", config=Config(retries={"max_attempts": 2}), creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretKey"],
        "aws_session_token": c["SessionToken"],
    })
    # A just-issued session token can be refused for a few seconds before STS accepts it.
    delay = 1.0
    for attempt in range(10):
        try:
            arn = sts.get_caller_identity()["Arn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidClientTokenId" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    assert ":assumed-role/" in arn, f"vended credentials are not a role session: {arn!r}"
    return arn.split(":assumed-role/", 1)[1].split("/", 1)[0]


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"expected a refusal, but credentials were vended: "
        f"{sorted(result.get('Credentials', {}))!r}"
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """With AmbiguousRoleResolution=Deny a login matching no rule gets no credentials; switching the
    same mapping to AuthenticatedRole vends that login the pool's authenticated role instead.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-arr-up-"),
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="arr-client", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"
    mapping_key = f"{provider}:{client_id}"

    identity_pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_arr_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{
            "ProviderName": provider, "ClientId": client_id, "ServerSideTokenCheck": False,
        }],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_gone(lambda: ci.delete_identity_pool(IdentityPoolId=identity_pool_id),
                         "ResourceNotFoundException"))

    default_name, default_arn = _make_role(ctx, iam, "arr-default", identity_pool_id)
    rule_name, rule_arn = _make_role(ctx, iam, "arr-rule", identity_pool_id)
    rules = {"Rules": [{
        "Claim": "custom:tier", "MatchType": "Equals", "Value": "gold", "RoleARN": rule_arn,
    }]}

    def _map(resolution):
        ci.set_identity_pool_roles(
            IdentityPoolId=identity_pool_id,
            Roles={"authenticated": default_arn},
            RoleMappings={mapping_key: {
                "Type": "Rules", "AmbiguousRoleResolution": resolution,
                "RulesConfiguration": rules,
            }},
        )
        stored = ci.get_identity_pool_roles(IdentityPoolId=identity_pool_id)["RoleMappings"]
        got = stored[mapping_key]["AmbiguousRoleResolution"]
        assert got == resolution, (
            f"GetIdentityPoolRoles reports AmbiguousRoleResolution {got!r} after setting "
            f"{resolution!r}"
        )

    _map("Deny")

    gold = _sign_in(idp, pool_id, client_id, "gold-user", [{"Name": "custom:tier", "Value": "gold"}])
    bronze = _sign_in(idp, pool_id, client_id, "bronze-user",
                      [{"Name": "custom:tier", "Value": "bronze"}])
    gold_id = ci.get_id(IdentityPoolId=identity_pool_id, Logins={provider: gold})["IdentityId"]
    bronze_id = ci.get_id(IdentityPoolId=identity_pool_id, Logins={provider: bronze})["IdentityId"]

    # The matching login is the control: the mapping, the trust and the rule role all work.
    gold_role = _vended_role(ctx, ci, gold_id, {provider: gold})
    assert gold_role == rule_name, (
        f"custom:tier='gold' equals the rule value, so the rule role was expected; the session "
        f"is for {'the authenticated role' if gold_role == default_name else gold_role!r}"
    )

    denied = _refusal(lambda: ci.get_credentials_for_identity(
        IdentityId=bronze_id, Logins={provider: bronze},
    ))
    assert denied == (
        "NotAuthorizedException",
        f"The ambiguous role mapping rules for: {provider} denied this request.",
    ), f"a login matching no rule under Deny was answered {denied!r}"

    _map("AuthenticatedRole")

    bronze_role = _vended_role(ctx, ci, bronze_id, {provider: bronze},
                               also_wait=("NotAuthorizedException",))
    assert bronze_role == default_name, (
        f"under AuthenticatedRole a login matching no rule gets the authenticated role; the "
        f"session is for {'the rule role' if bronze_role == rule_name else bronze_role!r}"
    )
    gold_again = _vended_role(ctx, ci, gold_id, {provider: gold})
    assert gold_again == rule_name, (
        f"switching the fallback must not change a matching login's role; the session is for "
        f"{'the authenticated role' if gold_again == default_name else gold_again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
