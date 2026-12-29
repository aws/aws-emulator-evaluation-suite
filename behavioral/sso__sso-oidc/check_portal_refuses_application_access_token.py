"""portal-refuses-application-access-token."""
from __future__ import annotations

import base64
import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "portal-refuses-application-access-token"
GROUP = "cross-service"
SERVICES = ["sso", "sso-oidc"]

_JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_CUSTOM_PROVIDER = "arn:aws:sso::aws:applicationProvider/custom"
_PORTAL_REFUSAL = "Session token not found or invalid"
_PARTITION = r"arn:aws(-[a-z]{1,5}){0,3}"
_INSTANCE_ID = r"(sso)?ins-[a-zA-Z0-9-.]{16}"
_STORE_ID = r"d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _refusal(fn) -> tuple[int, str, str]:
    """Status, code and message of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the portal to refuse the call, but it answered {sorted(result)!r}")


def _claims(jwt: str) -> dict:
    """The payload of a three-segment JWT; any other shape fails the check."""
    assert isinstance(jwt, str) and re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", jwt), (
        f"expected a three-segment JWT, got {jwt!r:.80}"
    )
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _remove_instance(admin, arn: str) -> None:
    """Delete the Identity Center instance and wait until it no longer lists."""
    admin.delete_instance(InstanceArn=arn)
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        if all(i["InstanceArn"] != arn for i in admin.list_instances()["Instances"]):
            return
        time.sleep(1)
    raise AssertionError("the Identity Center instance still lists 50 s after its delete")


def _create_instance(admin, ctx) -> str:
    """CreateInstance, retried while a prior instance's service-linked role is still being deleted."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, max(left - 120.0, 0.0)))
    while True:
        try:
            return admin.create_instance(Name=ctx.unique_name("sim2real-xsvc-portal"))["InstanceArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _active_store(admin, arn: str) -> str:
    """The identity store id of the instance once it reports ACTIVE."""
    status = None
    deadline = time.monotonic() + 50
    while time.monotonic() < deadline:
        desc = admin.describe_instance(InstanceArn=arn)
        status = desc["Status"]
        if status == "ACTIVE":
            return desc["IdentityStoreId"]
        time.sleep(1)
    raise AssertionError(f"the Identity Center instance stayed {status!r} instead of reaching ACTIVE")


def _exchange(idp, oidc, pool_id: str, client_id: str, user: str, secret: str, app: str) -> dict:
    """CreateTokenWithIAM for a fresh Cognito ID token, retried while the new grant propagates."""
    for attempt in range(10):
        id_token = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )["AuthenticationResult"]["IdToken"]
        try:
            return oidc.create_token_with_iam(clientId=app, grantType=_JWT_GRANT, assertion=id_token)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientException", "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data",
      "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """The access portal's account reads refuse an application access token from CreateTokenWithIAM
    that its refresh grant still honours; portal sessions need an interactive sign-in, so this grades
    the refusal of application tokens only, not acceptance of a portal session.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateTokenWithIAM.html
    Reference: https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_ListAccounts.html
    """
    admin = ctx.client("sso-admin")
    oidc = ctx.client("sso-oidc")
    portal = ctx.client("sso")
    idp = ctx.client("cognito-idp")
    store = ctx.client("identitystore")

    instance = _create_instance(admin, ctx)
    ctx.on_cleanup(_teardown(lambda a=instance: _remove_instance(admin, a), "ResourceNotFoundException"))
    shape = re.fullmatch(rf"{_PARTITION}:sso:::instance/({_INSTANCE_ID})", instance)
    assert shape, f"CreateInstance returned {instance!r}, not an Identity Center instance ARN"
    instance_id = shape.group(2)
    store_id = _active_store(admin, instance)
    assert re.fullmatch(_STORE_ID, store_id), f"DescribeInstance named identity store {store_id!r}"

    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-portal-pool"))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-portal-app"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(lambda p=pool_id, c=client_id: idp.delete_user_pool_client(
        UserPoolId=p, ClientId=c), "ResourceNotFoundException"))

    login = ctx.unique_name("sim2real-xsvc-portal-user")
    address = f"{login}@example.com"
    secret = "Portal-Probe-7Hx!"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": address}, {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=login: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=login, Password=secret, Permanent=True)

    person = store.create_user(
        IdentityStoreId=store_id, UserName=login, DisplayName=login,
        Name={"GivenName": "Jane", "FamilyName": "Doe"}, Emails=[{"Value": address, "Primary": True}],
    )["UserId"]
    ctx.on_cleanup(_teardown(lambda s=store_id, u=person: store.delete_user(IdentityStoreId=s, UserId=u),
                             "ResourceNotFoundException"))

    issuer = admin.create_trusted_token_issuer(
        InstanceArn=instance, Name=ctx.unique_name("sim2real-xsvc-portal-iss"), TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration={"OidcJwtConfiguration": {
            "IssuerUrl": f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}",
            "ClaimAttributePath": "email",
            "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY",
        }},
    )["TrustedTokenIssuerArn"]
    ctx.on_cleanup(_teardown(lambda t=issuer: admin.delete_trusted_token_issuer(TrustedTokenIssuerArn=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"{_PARTITION}:sso::{ctx.account}:trustedTokenIssuer/{re.escape(instance_id)}/tti-[a-f0-9-]{{36}}", issuer
    ), f"CreateTrustedTokenIssuer returned {issuer!r}, not an issuer ARN of this account and instance"

    app = admin.create_application(
        InstanceArn=instance, ApplicationProviderArn=_CUSTOM_PROVIDER,
        Name=ctx.unique_name("sim2real-xsvc-portal-cust"),
    )["ApplicationArn"]
    ctx.on_cleanup(_teardown(lambda a=app: admin.delete_application(ApplicationArn=a), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"{_PARTITION}:sso::{ctx.account}:application/{re.escape(instance_id)}/apl-[a-zA-Z0-9]{{16}}", app
    ), f"CreateApplication returned {app!r}, not an application ARN of this account and instance"
    admin.put_application_assignment_configuration(ApplicationArn=app, AssignmentRequired=False)
    admin.put_application_grant(ApplicationArn=app, GrantType=_JWT_GRANT, Grant={"JwtBearer": {
        "AuthorizedTokenIssuers": [{"TrustedTokenIssuerArn": issuer, "AuthorizedAudiences": [client_id]}],
    }})
    admin.put_application_grant(ApplicationArn=app, GrantType="refresh_token", Grant={"RefreshToken": {}})
    admin.put_application_authentication_method(
        ApplicationArn=app, AuthenticationMethodType="IAM",
        AuthenticationMethod={"Iam": {"ActorPolicy": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sso-oauth:CreateTokenWithIAM", "Resource": "*",
        }]}}},
    )

    issued = _exchange(idp, oidc, pool_id, client_id, login, secret, app)
    access = issued["accessToken"]
    for field in ("accessToken", "refreshToken"):
        assert isinstance(issued.get(field), str) and len(issued[field]) >= 32, (
            f"CreateTokenWithIAM returned {field} {issued.get(field)!r:.40}, expected an opaque token"
        )
    assert issued["refreshToken"] != access, "CreateTokenWithIAM returned one value as both access and refresh token"
    assert issued["tokenType"] == "Bearer", f"tokenType was {issued.get('tokenType')!r}, expected 'Bearer'"
    subject = _claims(issued["idToken"])["sub"]
    assert subject == person, (
        f"the ID token names subject {subject!r}, not the identity-store user created for this sign-in"
    )
    named = store.describe_user(IdentityStoreId=store_id, UserId=subject)["Emails"][0]["Value"]
    assert named == address, f"the token's subject resolves to {named!r}, expected {address!r}"

    reads = {
        "ListAccounts": lambda: portal.list_accounts(accessToken=access),
        "ListAccountRoles": lambda: portal.list_account_roles(accessToken=access, accountId=ctx.account),
        "GetRoleCredentials": lambda: portal.get_role_credentials(
            accessToken=access, accountId=ctx.account, roleName=ctx.unique_name("sim2real-xsvc-role")),
    }
    for op, call in reads.items():
        status, code, message = _refusal(call)
        assert (status, code) == (401, "UnauthorizedException"), (
            f"{op} with the application token answered {status} {code!r}, expected 401 UnauthorizedException"
        )
        assert message == _PORTAL_REFUSAL, f"{op} refusal message was {message!r}, expected {_PORTAL_REFUSAL!r}"

    renewed = oidc.create_token_with_iam(clientId=app, grantType="refresh_token", refreshToken=issued["refreshToken"])
    assert isinstance(renewed.get("accessToken"), str) and len(renewed["accessToken"]) >= 32, (
        f"the refresh grant returned accessToken {renewed.get('accessToken')!r:.40}"
    )
    assert renewed["accessToken"] != access, "the refresh grant returned the same access token it was given"
    renewed_subject = _claims(renewed["idToken"])["sub"]
    assert renewed_subject == person, (
        f"the refreshed ID token names {renewed_subject!r}, not the user the first token was issued to"
    )
    status, code, message = _refusal(lambda: portal.list_accounts(accessToken=renewed["accessToken"]))
    assert (status, code, message) == (401, "UnauthorizedException", _PORTAL_REFUSAL), (
        f"ListAccounts with the refreshed application token answered {(status, code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
