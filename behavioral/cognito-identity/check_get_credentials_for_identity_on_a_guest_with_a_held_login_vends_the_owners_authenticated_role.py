"""get-credentials-for-identity-on-a-guest-with-a-held-login-vends-the-owners-authenticated-role."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-credentials-for-identity-on-a-guest-with-a-held-login-vends-the-owners-authenticated-role"
GROUP = "merging"
SERVICES = ["cognito-identity"]

# Codes a just-created role answers with until IAM has propagated its trust policy.
_NOT_YET = ("InvalidIdentityPoolConfigurationException", "AccessDenied", "NotAuthorizedException")


def _remove(undo, *missing: str):
    """Cleanup calling ``undo``; only the resource's own not-found codes mean it is already gone."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _refused(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an answer fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call answered with keys {sorted(answer)!r}")


def _signed_in(ctx, idp) -> tuple[str, str, str]:
    """A user pool, app client and one confirmed member; returns (Logins key, client id, ID token)."""
    up = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gcguest-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _remove(lambda p=up: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    app = idp.create_user_pool_client(
        UserPoolId=up,
        ClientName="credential-merge-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    password = f"Cg4#{uuid.uuid4().hex[:14]}"
    idp.admin_create_user(UserPoolId=up, Username="held-login", MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=up, Username="held-login", Password=password, Permanent=True
    )
    result = idp.admin_initiate_auth(
        UserPoolId=up,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": "held-login", "PASSWORD": password},
    )["AuthenticationResult"]
    return f"cognito-idp.{ctx.region}.amazonaws.com/{up}", app, result["IdToken"]


def _role(ctx, iam, pool: str, amr: str) -> tuple[str, str]:
    """A role only this pool's identities of the given amr may assume; returns (name, arn)."""
    name = ctx.unique_name(f"sim2real-gcguest-{amr[:5]}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": "cognito-identity.amazonaws.com"},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {"cognito-identity.amazonaws.com:aud": pool},
                    "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": amr},
                },
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_remove(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _vend(ci, **kwargs) -> dict:
    """GetCredentialsForIdentity, retried a bounded number of times while new roles propagate."""
    for attempt in range(10):
        try:
            return ci.get_credentials_for_identity(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _session_role(ctx, creds: dict) -> str:
    """The role name of the STS session the vended credentials sign as."""
    sts = ctx.client(
        "sts",
        config=Config(retries={"max_attempts": 1}),
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )
    arn = sts.get_caller_identity()["Arn"]
    match = re.fullmatch(r"arn:[\w-]+:sts::(\d{12}):assumed-role/([\w+=,.@-]+)/[\w+=,.@-]+", arn)
    assert match, "the vended session is not an assumed-role principal"
    assert match.group(1) == ctx.account, "the vended session belongs to another account"
    return match.group(2)


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetCredentialsForIdentity given a guest IdentityId and a login another identity holds answers
    for that owner with authenticated-role credentials; the merged guest then vends nothing.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetCredentialsForIdentity.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    iam = ctx.client("iam")
    key, app, id_token = _signed_in(ctx, idp)

    pool = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_gcguest_"),
        AllowUnauthenticatedIdentities=True,
        CognitoIdentityProviders=[{"ProviderName": key, "ClientId": app}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _remove(lambda: ci.delete_identity_pool(IdentityPoolId=pool), "ResourceNotFoundException")
    )
    auth_name, auth_arn = _role(ctx, iam, pool, "authenticated")
    guest_name, guest_arn = _role(ctx, iam, pool, "unauthenticated")
    ci.set_identity_pool_roles(
        IdentityPoolId=pool, Roles={"authenticated": auth_arn, "unauthenticated": guest_arn}
    )

    owner = ci.get_id(IdentityPoolId=pool, Logins={key: id_token})["IdentityId"]
    guest = ci.get_id(IdentityPoolId=pool)["IdentityId"]
    shape = rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    assert re.fullmatch(shape, owner), "GetId with a login returned an id not in REGION:GUID form"
    assert re.fullmatch(shape, guest), "GetId without a login returned an id not in REGION:GUID form"
    assert owner != guest, "the guest and the member resolved to one identity before any merge"

    as_guest = _vend(ci, IdentityId=guest)
    assert as_guest["IdentityId"] == guest, "guest credentials were vended for another identity"
    assert _session_role(ctx, as_guest["Credentials"]) == guest_name, (
        "the guest's credentials are not a session of the unauthenticated role"
    )

    merged = _vend(ci, IdentityId=guest, Logins={key: id_token})
    assert merged["IdentityId"] == owner, (
        f"the guest id with the member's login answered for "
        f"{'the guest' if merged['IdentityId'] == guest else 'a third identity'}, not the owner"
    )
    creds = merged["Credentials"]
    assert set(creds) >= {"AccessKeyId", "SecretKey", "SessionToken", "Expiration"}, (
        f"the vended credentials carry {sorted(creds)!r}"
    )
    assert _session_role(ctx, creds) == auth_name, (
        "the merged call's credentials are not a session of the authenticated role"
    )

    held = ci.describe_identity(IdentityId=owner).get("Logins", [])
    assert held == [key], f"after the merge the owner holds {len(held)} provider(s), expected one"

    got = _refused(lambda: ci.get_credentials_for_identity(IdentityId=guest))
    assert got == ("NotAuthorizedException", f"Access to Identity '{guest}' is forbidden."), (
        f"guest credentials for the merged-away identity answered {got[0]!r}"
    )
    again = ci.get_credentials_for_identity(IdentityId=owner, Logins={key: id_token})
    assert again["IdentityId"] == owner, "after the refusal the owner's login vends for another id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
