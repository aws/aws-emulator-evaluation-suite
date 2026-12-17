"""guest-identity-upgraded-by-credentials-request-with-user-pool-token."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError
from botocore import UNSIGNED

from behavioral_harness import tags

CHECK = "guest-identity-upgraded-by-credentials-request-with-user-pool-token"
GROUP = "guest-upgrade"
SERVICES = ["cognito-identity"]

_FED = "cognito-identity.amazonaws.com"
_SESSION = "CognitoIdentityCredentials"
_PASSWORD = "Upgr4de!Guest-Pass9"


def _region_id(ctx, value, what: str) -> str:
    """``value`` once it fully matches the ``<region>:<uuid>`` form Cognito identity ids take."""
    assert isinstance(value, str) and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", value), (
        f"{what} {value!r} is not of the form <region>:<uuid>"
    )
    return value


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


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with keys {sorted(answer)!r}")


def _retry(call, codes: tuple[str, ...], attempts: int = 8):
    """``call()`` retried with backoff while IAM changes it depends on propagate."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _provider_of(id_token: str) -> str:
    """The identity pool provider name for an ID token: its issuer without the URL scheme."""
    payload = id_token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return claims["iss"].split("://", 1)[1]


def _web_identity_role(ctx, iam, pool_id: str, amr: str) -> tuple[str, str]:
    """A role an identity pool may assume for ``amr`` identities: (name, arn)."""
    name = ctx.unique_name(f"sim2real-upg-{amr[:5]}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _FED},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_FED}:aud": pool_id},
                "ForAnyValue:StringLike": {f"{_FED}:amr": amr},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _signed_in_token(ctx, idp) -> tuple[str, str]:
    """A user pool, an app client and one signed-in user's ID token: (client id, id token)."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-upg-users-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    client = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-upg-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-upg-member-")
    idp.admin_create_user(UserPoolId=pool, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=user, Password=_PASSWORD, Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=client, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]
    return client, auth["IdToken"]


def _caller_arn(ctx, vended: dict) -> str:
    """The STS caller ARN the vended credentials sign as."""
    creds = vended["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return _retry(sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A guest identity that presents a user pool ID token to GetCredentialsForIdentity keeps its
    IdentityId, gains that login, signs as the authenticated role, and is then refused guest
    credentials without the login (NotAuthorizedException).

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/switching-identities.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    ci = ctx.client("cognito-identity")
    public = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))

    client_id, id_token = _signed_in_token(ctx, idp)
    provider = _provider_of(id_token)

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_upg_pool").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _region_id(ctx, pool_id, "IdentityPoolId")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))
    guest_role, guest_arn = _web_identity_role(ctx, iam, pool_id, "unauthenticated")
    member_role, member_arn = _web_identity_role(ctx, iam, pool_id, "authenticated")
    _retry(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool_id,
        Roles={"unauthenticated": guest_arn, "authenticated": member_arn}),
        ("InvalidParameterException", "AccessDeniedException"))

    guest_id = _region_id(ctx, public.get_id(IdentityPoolId=pool_id)["IdentityId"], "IdentityId")
    as_guest = _retry(lambda: public.get_credentials_for_identity(IdentityId=guest_id),
                      ("InvalidIdentityPoolConfigurationException",))
    guest_arn_seen = _caller_arn(ctx, as_guest)
    assert guest_arn_seen.endswith(f":assumed-role/{guest_role}/{_SESSION}"), (
        f"before sign-in the guest signs as {guest_arn_seen!r}, not the unauthenticated role"
    )
    before = ci.describe_identity(IdentityId=guest_id)
    assert not before.get("Logins"), f"a fresh guest identity lists logins {before['Logins']!r}"

    logins = {provider: id_token}
    upgraded = _retry(lambda: public.get_credentials_for_identity(
        IdentityId=guest_id, Logins=logins), ("InvalidIdentityPoolConfigurationException",))
    assert upgraded["IdentityId"] == guest_id, (
        "presenting a login moved the guest to another IdentityId "
        f"(same id: {upgraded['IdentityId'] == guest_id})"
    )
    member_arn_seen = _caller_arn(ctx, upgraded)
    assert member_arn_seen.endswith(f":assumed-role/{member_role}/{_SESSION}"), (
        f"with the login the identity signs as {member_arn_seen!r}, not the authenticated role"
    )

    after = ci.describe_identity(IdentityId=guest_id)
    assert after.get("Logins") == [provider], (
        f"DescribeIdentity lists logins {after.get('Logins')!r}, expected only the user pool"
    )
    found = _region_id(ctx, public.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"],
                       "IdentityId")
    assert found == guest_id, "GetId with the linked token found an identity other than the guest's"

    code, message = _refusal(lambda: public.get_credentials_for_identity(IdentityId=guest_id))
    expected = f"Access to Identity '{guest_id}' is forbidden."
    assert (code, message) == ("NotAuthorizedException", expected), (
        f"guest credentials for the now-authenticated identity answered {code!r} "
        f"(message as expected: {message == expected})"
    )
    again = public.get_credentials_for_identity(IdentityId=guest_id, Logins=logins)
    assert _caller_arn(ctx, again).endswith(f":assumed-role/{member_role}/{_SESSION}"), (
        "the identity no longer vends the authenticated role with its login"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
