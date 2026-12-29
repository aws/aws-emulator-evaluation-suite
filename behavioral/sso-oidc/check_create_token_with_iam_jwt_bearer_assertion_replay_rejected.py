"""create-token-with-iam-jwt-bearer-assertion-replay-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-with-iam-jwt-bearer-assertion-replay-rejected"
GROUP = "error-semantics"
SERVICES = ["sso-oidc"]

_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_PARTITION = r"arn:aws(?:-[a-z]{1,5}){0,3}"
_HEX_UUID = r"[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}"
_SIGN_IN_SECRET = "Oidc-Replay-Leg-2w!"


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


def _estate(ctx, admin, idp, store) -> dict:
    """Own instance, user pool, matching pool and directory users, and a trusted token issuer."""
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
    return {"instance": instance_arn, "pool": pool_id, "client": client_id,
            "username": username, "user_id": user_id, "issuer": issuer_arn}


# A per-account Identity Center instance is created and deleted by the check.
@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """A JWT-bearer assertion exchanged once is refused when presented again at the same
    application, while a freshly minted assertion for the same user is still exchanged.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    """
    admin = ctx.client("sso-admin")
    idp = ctx.client("cognito-idp")
    oidc = ctx.client("sso-oidc")
    estate = _estate(ctx, admin, idp, ctx.client("identitystore"))
    app_arn = _application(ctx, admin, estate["instance"], estate["issuer"], estate["client"], False)
    _exchange(ctx, idp, oidc, estate["pool"], estate["client"], estate["username"], app_arn)

    assertion = idp.admin_initiate_auth(
        UserPoolId=estate["pool"], ClientId=estate["client"], AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": estate["username"], "PASSWORD": _SIGN_IN_SECRET},
    )["AuthenticationResult"]["IdToken"]
    once = oidc.create_token_with_iam(clientId=app_arn, grantType=_JWT_BEARER, assertion=assertion)
    _opaque(once.get("accessToken"), f"the first exchange's access token in {sorted(once)}")
    assert _claims(once["idToken"])["sub"] == estate["user_id"], (
        f"the first exchange named {_claims(once['idToken']).get('sub')!r}, not the directory user"
    )
    try:
        again = oidc.create_token_with_iam(clientId=app_arn, grantType=_JWT_BEARER, assertion=assertion)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err["Message"])
        assert got == ("InvalidGrantException", "JWT is already redeemed"), (
            f"replaying a redeemed assertion answered {got!r}"
        )
    else:
        raise AssertionError(f"a redeemed assertion was exchanged a second time: {sorted(again)}")

    fresh = idp.admin_initiate_auth(
        UserPoolId=estate["pool"], ClientId=estate["client"], AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": estate["username"], "PASSWORD": _SIGN_IN_SECRET},
    )["AuthenticationResult"]["IdToken"]
    assert fresh != assertion, "the user pool minted the same ID token twice"
    later = oidc.create_token_with_iam(clientId=app_arn, grantType=_JWT_BEARER, assertion=fresh)
    assert _claims(later["idToken"])["sub"] == estate["user_id"], (
        f"a fresh assertion after the replay named {_claims(later['idToken']).get('sub')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
