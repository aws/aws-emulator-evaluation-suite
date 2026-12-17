"""open-id-token-amr-is-multi-valued-so-an-all-values-authenticated-trust-rejected."""
from __future__ import annotations

import base64
import json
import re
import time
import uuid

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "open-id-token-amr-is-multi-valued-so-an-all-values-authenticated-trust-rejected"
GROUP = "basic-flow-amr"
SERVICES = ["cognito-identity", "sts"]

_LABEL = "amr-multi-valued"
_ISSUER = "cognito-identity.amazonaws.com"
_DENIED = "Not authorized to perform sts:AssumeRoleWithWebIdentity"


def _guarded(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _drop_role(iam, name: str) -> None:
    iam.delete_role(RoleName=name)


def _payload(token: str) -> dict:
    """The JSON claims segment of a compact JWT."""
    segments = token.split(".")
    assert len(segments) == 3, f"the token has {len(segments)} segments, not a compact JWT's 3"
    body = segments[1] + "=" * (-len(segments[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _trust(pool_id: str, amr_condition: dict) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {f"{_ISSUER}:aud": pool_id}, **amr_condition},
        }],
    })


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(answer)!r}")


def _assume_once_trusted(step: str, fn):
    """``fn()`` retried with backoff, at most 10 times, while a new trust policy propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if attempt == 9:
                raise AssertionError(f"{step}: STS still refuses the token: {exc}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """GetOpenIdToken for a user pool login yields a multi-valued amr (authenticated, provider, sign-in),
    so STS admits it under ForAnyValue and under ForAllValues listing all three, but refuses it under
    ForAllValues missing a member; the guest token is refused by the authenticated-only trust.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-trust-and-permissions.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    public = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    user_pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-amr-users-"),
        UserPoolTags={"sim2real": _LABEL},
    )["UserPool"]["Id"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", user_pool_id), (
        f"the user pool id {user_pool_id!r} is not of this region's form"
    )
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=user_pool_id),
                            "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool_id, ClientName="amr-reader", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"the app client id {client_id!r} is malformed"

    username = ctx.unique_name("amr-member-")
    secret = f"Pw-{uuid.uuid4().hex}-Z9"
    idp.admin_create_user(UserPoolId=user_pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=user_pool_id, Username=username, Password=secret,
                                Permanent=True)
    attributes = idp.admin_get_user(UserPoolId=user_pool_id, Username=username)["UserAttributes"]
    user_sub = next(a["Value"] for a in attributes if a["Name"] == "sub")
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", user_sub), (
        f"the user's sub {user_sub!r} is not a UUID"
    )
    id_token = idp.admin_initiate_auth(
        UserPoolId=user_pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]
    assert _payload(id_token).get("sub") == user_sub, "the ID token names another user"

    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_amr").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id}],
        IdentityPoolTags={"sim2real": _LABEL},
    )["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", pool_id), (
        f"the identity pool id {pool_id!r} is not of this region's form"
    )
    ctx.on_cleanup(_guarded(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                            "ResourceNotFoundException"))

    any_role = ctx.unique_name("sim2real-xsvc-amr-any-")
    any_arn = iam.create_role(
        RoleName=any_role,
        AssumeRolePolicyDocument=_trust(
            pool_id, {"ForAnyValue:StringLike": {f"{_ISSUER}:amr": "authenticated"}}),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: _drop_role(iam, any_role), "NoSuchEntity"))
    logins = {provider: id_token}
    identity_id = public.get_id(IdentityPoolId=pool_id, Logins=logins)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", identity_id), (
        f"GetId returned {identity_id!r}, not an identity id of this region"
    )
    issued = public.get_open_id_token(IdentityId=identity_id, Logins=logins)
    assert issued["IdentityId"] == identity_id, (
        f"GetOpenIdToken answered for {issued['IdentityId']!r}, not the identity GetId returned"
    )
    token = issued["Token"]
    claims = _payload(token)
    member_amr = ["authenticated", provider, f"{provider}:CognitoSignIn:{user_sub}"]
    token_amr = claims.get("amr")
    assert isinstance(token_amr, list) and sorted(token_amr) == sorted(member_amr), (
        f"the authenticated token's amr is {token_amr!r}, expected {member_amr!r}"
    )
    assert claims.get("aud") == pool_id and claims.get("sub") == identity_id, (
        "the token's aud and sub are not the identity pool and the identity"
    )

    twins = {}
    for label, allowed in (("narrow", ["authenticated"]),
                           ("short", ["authenticated", provider]),
                           ("full", member_amr)):
        twin = ctx.unique_name(f"sim2real-xsvc-amr-{label}-")
        twins[label] = (twin, iam.create_role(
            RoleName=twin,
            AssumeRolePolicyDocument=_trust(
                pool_id, {"ForAllValues:StringEquals": {f"{_ISSUER}:amr": allowed}}),
            Tags=[{"Key": "sim2real", "Value": _LABEL}],
        )["Role"]["Arn"])
        ctx.on_cleanup(_guarded(lambda n=twin: _drop_role(iam, n), "NoSuchEntity"))

    guest_id = public.get_id(IdentityPoolId=pool_id)["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:[0-9a-f-]+", guest_id), (
        f"the guest identity id {guest_id!r} is not of this region's form"
    )
    assert guest_id != identity_id, "GetId for a guest returned the authenticated identity"
    guest_token = public.get_open_id_token(IdentityId=guest_id)["Token"]
    guest_amr = _payload(guest_token).get("amr")
    assert guest_amr == ["unauthenticated"], f"the guest token's amr is {guest_amr!r}"

    session = ctx.unique_name("amr-")[:60]
    admitted = _assume_once_trusted("the ForAnyValue trust", lambda: sts.assume_role_with_web_identity(
        RoleArn=any_arn, RoleSessionName=session, WebIdentityToken=token))
    assert admitted["SubjectFromWebIdentityToken"] == identity_id, (
        "STS names another subject than the identity the token was issued for"
    )
    assert admitted["Audience"] == pool_id, "STS names another audience than the identity pool"
    assert admitted["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{any_role}/{session}"), (
        f"the session is {admitted['AssumedRoleUser']['Arn']!r}, not the ForAnyValue role's"
    )

    guest_refusal = _refused(lambda: sts.assume_role_with_web_identity(
        RoleArn=any_arn, RoleSessionName=session, WebIdentityToken=guest_token))
    assert guest_refusal == ("AccessDenied", _DENIED), (
        f"the guest token at the authenticated-only role was answered {guest_refusal!r}"
    )

    full_role, full_arn = twins["full"]
    listed = _assume_once_trusted("the ForAllValues trust listing every amr member", lambda: (
        sts.assume_role_with_web_identity(
            RoleArn=full_arn, RoleSessionName=session, WebIdentityToken=token)))
    assert listed["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{full_role}/{session}"), (
        f"the session is {listed['AssumedRoleUser']['Arn']!r}, not the fully listed role's"
    )
    assert listed["SubjectFromWebIdentityToken"] == identity_id, (
        "the fully listed trust admitted the token for another subject"
    )

    for label in ("narrow", "short"):
        refusal = _refused(lambda a=twins[label][1]: sts.assume_role_with_web_identity(
            RoleArn=a, RoleSessionName=session, WebIdentityToken=token))
        assert refusal == ("AccessDenied", _DENIED), (
            f"a ForAllValues trust missing an amr member ({label}) answered {refusal!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
