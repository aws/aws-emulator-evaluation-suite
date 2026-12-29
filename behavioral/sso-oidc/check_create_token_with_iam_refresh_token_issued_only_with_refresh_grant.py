"""create-token-with-iam-refresh-token-issued-only-with-refresh-grant."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-with-iam-refresh-token-issued-only-with-refresh-grant"
GROUP = "data-plane"
SERVICES = ["sso-oidc"]

_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_PARTITION = r"arn:aws(?:-[a-z]{1,5}){0,3}"
_HEX_UUID = r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
_SIGN_IN_SECRET = "Oidc-Refresh-Grant-7q!"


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


def _shaped(value, pattern: str, what: str) -> str:
    """Return ``value`` once it matches in full the form AWS documents for ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has an undocumented form: {value!r}"
    return value


def _opaque(value, what: str) -> str:
    """Return ``value`` once it is a non-empty opaque token string with no whitespace."""
    assert isinstance(value, str) and re.fullmatch(r"\S+", value), f"{what} is not a non-empty token string"
    return value


def _own_instance(ctx, admin) -> tuple[str, str]:
    """Create this check's own Identity Center instance and wait for it to be ACTIVE."""
    try:
        arn = admin.create_instance(
            Name=ctx.unique_name("sim2real-oidcrt-"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["InstanceArn"]
    except ClientError as exc:
        raise AssertionError(
            "the check needs an account without an Identity Center instance of its own: "
            f"CreateInstance answered {exc.response['Error']['Code']!r}"
        ) from exc
    ctx.on_cleanup(lambda a=arn: _delete_instance(admin, a))
    _shaped(arn, rf"{_PARTITION}:sso:::instance/(?:sso)?ins-[a-zA-Z0-9-.]{{16}}", "InstanceArn")
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        desc = admin.describe_instance(InstanceArn=arn)
        status = desc["Status"]
        if status == "ACTIVE":
            return arn, _shaped(desc["IdentityStoreId"], r"d-[0-9a-f]{10}", "IdentityStoreId")
        time.sleep(2)
    raise AssertionError(f"the new instance never reached ACTIVE, last status {status!r}")


def _delete_instance(admin, arn: str) -> None:
    """Delete the instance and poll until ListInstances no longer holds it."""
    _teardown(lambda: admin.delete_instance(InstanceArn=arn), "ResourceNotFoundException")()
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        listed = admin.list_instances()["Instances"]
        if not any(i["InstanceArn"] == arn for i in listed):
            return
        time.sleep(2)
    raise AssertionError("the deleted Identity Center instance was still listed after 50 s")


def _user_pool(ctx, idp) -> tuple[str, str]:
    """A user pool and public app client whose ID tokens serve as the JWT-bearer assertion."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-oidcrt-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    _shaped(pool_id, rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", "user pool Id")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-oidcrt-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    return pool_id, _shaped(client_id, r"[\w+]{1,128}", "app client ClientId")


def _application(ctx, admin, instance_arn: str, issuer_arn: str, audience: str,
                 with_refresh: bool) -> str:
    """A customer managed application trusting the issuer; the refresh grant only when asked."""
    app_arn = admin.create_application(
        InstanceArn=instance_arn,
        ApplicationProviderArn="arn:aws:sso::aws:applicationProvider/custom",
        Name=ctx.unique_name("sim2real-oidcrt-apl-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationArn"]
    ctx.on_cleanup(_teardown(lambda a=app_arn: admin.delete_application(ApplicationArn=a),
                             "ResourceNotFoundException"))
    instance_id = instance_arn.rsplit("/", 1)[1]
    _shaped(app_arn, rf"{_PARTITION}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}",
            "ApplicationArn")
    admin.put_application_assignment_configuration(ApplicationArn=app_arn, AssignmentRequired=False)
    admin.put_application_grant(
        ApplicationArn=app_arn,
        GrantType=_JWT_BEARER,
        Grant={"JwtBearer": {"AuthorizedTokenIssuers": [
            {"TrustedTokenIssuerArn": issuer_arn, "AuthorizedAudiences": [audience]}
        ]}},
    )
    if with_refresh:
        admin.put_application_grant(
            ApplicationArn=app_arn, GrantType="refresh_token", Grant={"RefreshToken": {}}
        )
    admin.put_application_authentication_method(
        ApplicationArn=app_arn,
        AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": ctx.account},
                "Action": "sso-oauth:CreateTokenWithIAM",
                "Resource": app_arn,
            }],
        }}},
    )
    return app_arn


def _exchange(ctx, idp, oidc, pool_id: str, client_id: str, username: str, app_arn: str) -> dict:
    """Exchange a fresh ID token at the application, retrying while its configuration propagates."""
    last = None
    for attempt in range(10):
        id_token = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _SIGN_IN_SECRET},
        )["AuthenticationResult"]["IdToken"]
        try:
            return oidc.create_token_with_iam(
                clientId=app_arn, grantType=_JWT_BEARER, assertion=id_token
            )
        except ClientError as exc:
            # A new application, grant or actor policy is refused until it propagates.
            last = exc.response["Error"]
            if last["Code"] not in ("InvalidClientException", "AccessDeniedException",
                                    "InvalidGrantException"):
                raise
        if (ctx.time_left() or 900.0) < 60:
            break
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the JWT-bearer exchange never succeeded; last refusal {last!r}")


def _claims(jwt: str) -> dict:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


# A per-account Identity Center instance is created and deleted by the check.
@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """A JWT-bearer exchange returns a refresh token only from an application holding the
    refresh_token grant; a twin without it gets an access token for the same user and none.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    admin = ctx.client("sso-admin")
    idp = ctx.client("cognito-idp")
    store = ctx.client("identitystore")
    oidc = ctx.client("sso-oidc")

    instance_arn, store_id = _own_instance(ctx, admin)
    pool_id, client_id = _user_pool(ctx, idp)

    mailbox = f"{ctx.unique_name('oidcrt')}@example.com"
    username = ctx.unique_name("sim2real-oidcrt-u-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        TemporaryPassword=_SIGN_IN_SECRET,
        UserAttributes=[{"Name": "email", "Value": mailbox},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SIGN_IN_SECRET, Permanent=True
    )
    store_user = ctx.unique_name("sim2real-oidcrt-idc-")
    user_id = store.create_user(
        IdentityStoreId=store_id, UserName=store_user, DisplayName=store_user,
        Name={"GivenName": "Jane", "FamilyName": "Doe"},
        Emails=[{"Value": mailbox, "Primary": True}],
    )["UserId"]
    ctx.on_cleanup(_teardown(
        lambda u=user_id: store.delete_user(IdentityStoreId=store_id, UserId=u),
        "ResourceNotFoundException"))
    _shaped(user_id, rf"(?:[0-9a-f]{{10}}-)?{_HEX_UUID}", "directory UserId")

    issuer_arn = admin.create_trusted_token_issuer(
        InstanceArn=instance_arn,
        Name=ctx.unique_name("sim2real-oidcrt-tti-"),
        TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration={"OidcJwtConfiguration": {
            "IssuerUrl": f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}",
            "ClaimAttributePath": "email",
            "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY",
        }},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TrustedTokenIssuerArn"]
    ctx.on_cleanup(_teardown(
        lambda t=issuer_arn: admin.delete_trusted_token_issuer(TrustedTokenIssuerArn=t),
        "ResourceNotFoundException"))
    _shaped(issuer_arn, rf"{_PARTITION}:sso::{ctx.account}:trustedTokenIssuer/"
            rf"{re.escape(instance_arn.rsplit('/', 1)[1])}/tti-{_HEX_UUID}", "TrustedTokenIssuerArn")

    with_grant = _application(ctx, admin, instance_arn, issuer_arn, client_id, True)
    without_grant = _application(ctx, admin, instance_arn, issuer_arn, client_id, False)
    assert with_grant != without_grant, f"the twin applications share one ARN {with_grant!r}"

    granted = admin.get_application_grant(ApplicationArn=with_grant, GrantType="refresh_token")
    assert "RefreshToken" in granted["Grant"], f"refresh grant read back as {granted['Grant']!r}"

    plain = _exchange(ctx, idp, oidc, pool_id, client_id, username, without_grant)
    assert plain["tokenType"] == "Bearer", f"tokenType was {plain['tokenType']!r}"
    _opaque(plain.get("accessToken"), "the access token of the application without a refresh grant")
    assert "refreshToken" not in plain, (
        "an application without the refresh_token grant was issued a refresh token"
    )
    plain_claims = _claims(plain["idToken"])
    assert plain_claims["sub"] == user_id, (
        f"ID token sub {plain_claims.get('sub')!r} is not the resolved user {user_id!r}"
    )

    full = _exchange(ctx, idp, oidc, pool_id, client_id, username, with_grant)
    assert full["tokenType"] == "Bearer", f"tokenType was {full['tokenType']!r}"
    _opaque(full.get("accessToken"), "the access token of the application with a refresh grant")
    _opaque(full.get("refreshToken"), f"the refresh token of the application with the grant in {sorted(full)}")
    assert full["refreshToken"] != full["accessToken"], "refresh token equals the access token"
    full_claims = _claims(full["idToken"])
    assert full_claims["sub"] == user_id, (
        f"ID token sub {full_claims.get('sub')!r} is not the resolved user {user_id!r}"
    )
    assert full_claims["aws:application_arn"] == with_grant, (
        f"ID token names application {full_claims.get('aws:application_arn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
