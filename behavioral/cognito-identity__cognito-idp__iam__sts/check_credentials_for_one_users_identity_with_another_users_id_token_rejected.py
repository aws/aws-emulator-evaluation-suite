"""credentials-for-one-users-identity-with-another-users-id-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "credentials-for-one-users-identity-with-another-users-id-token-rejected"
GROUP = "enhanced-flow"
SERVICES = ["cognito-identity", "cognito-idp", "iam", "sts"]

_SECRET = "Xsvc-Login-7395!"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# No API reports when a new role's trust becomes usable; the bounded retry at first use keeps the
# check correct, and this pause before it only makes the retry unnecessary.
_ROLE_SETTLE_S = 15


def _expect_shape(value, pattern, label):
    """Assert ``value`` is a string of the documented ``pattern`` shape and return it."""
    ok = isinstance(value, str) and re.fullmatch(pattern, value) is not None
    assert ok, f"{label} does not have the shape {pattern!r} (got {len(str(value))} characters)"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _id_token(idp, pool_id, client_id, username):
    """Create ``username`` with a permanent password and return one sign-in's ID token."""
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS", TemporaryPassword=_SECRET
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    return auth["AuthenticationResult"]["IdToken"]


def _vend(cid, identity_id, logins):
    """Credentials for ``identity_id``, waiting out only the new role's trust propagation."""
    pause = 1.0
    for attempt in range(10):
        try:
            return cid.get_credentials_for_identity(IdentityId=identity_id, Logins=logins)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidIdentityPoolConfigurationException":
                raise
            if attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _pool_identities(cid, identity_pool):
    """IdentityId -> listed logins, for every identity the pool holds."""
    seen, token = {}, None
    while True:
        kw = {"NextToken": token} if token else {}
        page = cid.list_identities(IdentityPoolId=identity_pool, MaxResults=60, **kw)
        for ident in page["Identities"]:
            seen[ident["IdentityId"]] = sorted(ident.get("Logins", []))
        token = page.get("NextToken")
        if not token:
            return seen


def _caller_arn(ctx, vended):
    c = vended["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretKey"],
        "aws_session_token": c["SessionToken"],
    })
    return sts.get_caller_identity()["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetCredentialsForIdentity refuses one user's IdentityId presented with another user's valid
    ID token (NotAuthorizedException) and vends nothing; each user's own token still vends.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetCredentialsForIdentity.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")
    iam = ctx.client("iam")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    _expect_shape(pool_id, rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", "the user pool id")
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-web", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    _expect_shape(client_id, r"[\w+]{1,128}", "the app client id")
    issuer_key = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    identity_pool = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_pair_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": issuer_key, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _expect_shape(identity_pool, rf"{re.escape(ctx.region)}:{_UUID}", "the identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=identity_pool),
                             "ResourceNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-signedin-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {"cognito-identity.amazonaws.com:aud": identity_pool},
                    "ForAnyValue:StringLike": {
                        "cognito-identity.amazonaws.com:amr": "authenticated"
                    },
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # fixed-wait: IAM role trust propagation, which no API reports; no assertion depends on it
    time.sleep(_ROLE_SETTLE_S)
    cid.set_identity_pool_roles(IdentityPoolId=identity_pool, Roles={"authenticated": role_arn})

    owner_token = _id_token(idp, pool_id, client_id, ctx.unique_name("owner-"))
    other_token = _id_token(idp, pool_id, client_id, ctx.unique_name("other-"))
    owner_id = cid.get_id(IdentityPoolId=identity_pool,
                          Logins={issuer_key: owner_token})["IdentityId"]
    other_id = cid.get_id(IdentityPoolId=identity_pool,
                          Logins={issuer_key: other_token})["IdentityId"]
    id_shape = rf"{re.escape(ctx.region)}:{_UUID}"
    _expect_shape(owner_id, id_shape, "the owner's IdentityId")
    _expect_shape(other_id, id_shape, "the other user's IdentityId")
    assert owner_id != other_id, "two users resolved to one identity"

    partition = role_arn.split(":")[1]
    session_arn = (
        f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/CognitoIdentityCredentials"
    )
    control = _vend(cid, owner_id, {issuer_key: owner_token})
    assert control["IdentityId"] == owner_id, "the control vended for another identity"
    assert _caller_arn(ctx, control) == session_arn, (
        "the owner's own token vended credentials that STS does not resolve to "
        f"'assumed-role/{role_name}/CognitoIdentityCredentials' in this account"
    )

    got = _refusal(lambda: cid.get_credentials_for_identity(
        IdentityId=owner_id, Logins={issuer_key: other_token}
    ))
    assert got == (
        "NotAuthorizedException",
        "Logins don't match. Please include at least one valid login for this identity or "
        "identity pool.",
    ), f"presenting another user's token for an identity answered {got!r}"

    held = _pool_identities(cid, identity_pool)
    assert held == {owner_id: [issuer_key], other_id: [issuer_key]}, (
        f"after the refusal the pool holds {len(held)} identities with logins "
        f"{sorted(held.values())!r}; expected the two identities unchanged, one login each"
    )

    again = _vend(cid, owner_id, {issuer_key: owner_token})
    assert _caller_arn(ctx, again) == session_arn, (
        "after the refusal the owner's own token no longer vends the authenticated role's session "
        "in this account"
    )
    theirs = _vend(cid, other_id, {issuer_key: other_token})
    assert theirs["IdentityId"] == other_id, "the other user's token vended for another identity"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
