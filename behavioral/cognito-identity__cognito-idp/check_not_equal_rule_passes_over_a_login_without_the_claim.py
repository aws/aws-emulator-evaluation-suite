"""not-equal-rule-passes-over-a-login-without-the-claim."""
from __future__ import annotations

import base64
import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "not-equal-rule-passes-over-a-login-without-the-claim"
GROUP = "role-mapping"
SERVICES = ["cognito-identity", "cognito-idp"]

_PASSWORD = "Rm7#vQ2!kLp9xZ"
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


def _claims(jwt):
    """The decoded payload of a compact JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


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


def _vended_role(ctx, ci, identity_id, logins):
    """The role name of the session GetCredentialsForIdentity vends, read back through STS."""
    delay = 2.0
    for attempt in range(10):
        try:
            creds = ci.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _TRUST_NOT_READY or attempt == 9:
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A NotEqual rule is not evaluated for a login whose token lacks the claim: that login gets
    the fallback role, while a login carrying a different value matches the rule's role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-ne-up-"),
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="ne-client", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    identity_pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_ne_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{
            "ProviderName": provider, "ClientId": client_id, "ServerSideTokenCheck": False,
        }],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_gone(lambda: ci.delete_identity_pool(IdentityPoolId=identity_pool_id),
                         "ResourceNotFoundException"))

    default_name, default_arn = _make_role(ctx, iam, "ne-default", identity_pool_id)
    rule_name, rule_arn = _make_role(ctx, iam, "ne-rule", identity_pool_id)

    mapping = {
        "Type": "Rules",
        "AmbiguousRoleResolution": "AuthenticatedRole",
        "RulesConfiguration": {"Rules": [{
            "Claim": "custom:tier", "MatchType": "NotEqual", "Value": "silver", "RoleARN": rule_arn,
        }]},
    }
    ci.set_identity_pool_roles(
        IdentityPoolId=identity_pool_id,
        Roles={"authenticated": default_arn},
        RoleMappings={f"{provider}:{client_id}": mapping},
    )
    stored = ci.get_identity_pool_roles(IdentityPoolId=identity_pool_id)["RoleMappings"]
    assert stored == {f"{provider}:{client_id}": mapping}, (
        f"GetIdentityPoolRoles returned {stored!r}, expected the one NotEqual mapping just set"
    )

    with_claim = _sign_in(idp, pool_id, client_id, "with-tier",
                          [{"Name": "custom:tier", "Value": "gold"}])
    without_claim = _sign_in(idp, pool_id, client_id, "without-tier", [])
    assert _claims(with_claim).get("custom:tier") == "gold", (
        f"the first user's ID token carries custom:tier={_claims(with_claim).get('custom:tier')!r}"
    )
    assert "custom:tier" not in _claims(without_claim), (
        f"the second user's ID token unexpectedly carries custom:tier: {_claims(without_claim)!r}"
    )

    gold_id = ci.get_id(IdentityPoolId=identity_pool_id, Logins={provider: with_claim})["IdentityId"]
    bare_id = ci.get_id(IdentityPoolId=identity_pool_id,
                        Logins={provider: without_claim})["IdentityId"]
    assert gold_id != bare_id, "two different users resolved to one identity"

    gold_role = _vended_role(ctx, ci, gold_id, {provider: with_claim})
    assert gold_role == rule_name, (
        f"custom:tier='gold' satisfies NotEqual 'silver', so the rule role was expected; "
        f"the session is for {'the default role' if gold_role == default_name else gold_role!r}"
    )

    bare_role = _vended_role(ctx, ci, bare_id, {provider: without_claim})
    assert bare_role == default_name, (
        f"a token without custom:tier must skip the NotEqual rule and fall back to the "
        f"authenticated role; the session is for "
        f"{'the rule role' if bare_role == rule_name else bare_role!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
