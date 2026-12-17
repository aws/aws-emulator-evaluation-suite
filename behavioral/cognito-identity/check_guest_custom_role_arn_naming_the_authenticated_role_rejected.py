"""guest-custom-role-arn-naming-the-authenticated-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError
from botocore import UNSIGNED

from behavioral_harness import tags

CHECK = "guest-custom-role-arn-naming-the-authenticated-role-rejected"
GROUP = "guest-role-selection"
SERVICES = ["cognito-identity"]

_WEB_PRINCIPAL = "cognito-identity.amazonaws.com"
_ROLE_SESSION = "CognitoIdentityCredentials"


def _region_id(ctx, value, what: str) -> str:
    """``value`` once it fully matches the ``<region>:<uuid>`` form Cognito identity ids take."""
    assert isinstance(value, str) and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", value), (
        f"{what} {value!r} is not of the form <region>:<uuid>"
    )
    return value


def _teardown(undo, *gone: str):
    """Cleanup that runs ``undo()`` and re-raises anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refused_with(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call fails the check, naming what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, returning keys {sorted(out)!r}")


def _patiently(call, retry_on: tuple[str, ...], limit: int = 8):
    """``call()`` with exponential backoff while a just-created role becomes usable."""
    wait = 1.0
    for i in range(limit):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_on or i == limit - 1:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 8.0)
    raise AssertionError("unreachable")


def _trusting_role(ctx, iam, pool: str, amr: str) -> tuple[str, str]:
    """(name, arn) of a role whose trust admits ``pool`` identities with ``amr`` in their amr."""
    name = ctx.unique_name(f"sim2real-crole-{amr[:4].strip('*') or 'any'}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _WEB_PRINCIPAL},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_WEB_PRINCIPAL}:aud": pool},
                "ForAnyValue:StringLike": {f"{_WEB_PRINCIPAL}:amr": amr},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return name, arn


def _session_arn(ctx, answer: dict) -> str:
    """The caller ARN STS reports for the credentials GetCredentialsForIdentity returned."""
    c = answer["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretKey"],
        "aws_session_token": c["SessionToken"],
    })
    return _patiently(sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A guest identity cannot pick the pool's authenticated role with CustomRoleArn, even though
    that role trusts the pool: the request is refused and the guest still vends only its own role.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/role-based-access-control.html
    """
    iam = ctx.client("iam")
    ci = ctx.client("cognito-identity")
    anon = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))

    pool = _region_id(ctx, ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_crole_pool").replace("-", "_"),
        AllowUnauthenticatedIdentities=True,
        AllowClassicFlow=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"], "IdentityPoolId")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool),
                             "ResourceNotFoundException"))
    guest_name, guest_arn = _trusting_role(ctx, iam, pool, "unauthenticated")
    # Trusts every identity of the pool, guests included, so only Cognito's role choice can refuse.
    wide_name, wide_arn = _trusting_role(ctx, iam, pool, "*")
    _patiently(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool, Roles={"unauthenticated": guest_arn, "authenticated": wide_arn}),
        ("InvalidParameterException", "AccessDeniedException"))

    guest = _region_id(ctx, anon.get_id(IdentityPoolId=pool)["IdentityId"], "IdentityId")
    control = _patiently(lambda: anon.get_credentials_for_identity(IdentityId=guest),
                         ("InvalidIdentityPoolConfigurationException",))
    assert _session_arn(ctx, control).endswith(f":assumed-role/{guest_name}/{_ROLE_SESSION}"), (
        "without CustomRoleArn the guest does not sign as the unauthenticated role"
    )

    code, message = _refused_with(lambda: anon.get_credentials_for_identity(
        IdentityId=guest, CustomRoleArn=wide_arn))
    assert (code, message) == (
        "InvalidParameterException",
        "Only SAML providers and providers with RoleMappings support custom role ARN.",
    ), f"a guest asking for the authenticated role answered {code!r}: {message!r}"

    # The role's trust admits this guest: its own pool token assumes it through STS directly.
    token = anon.get_open_id_token(IdentityId=guest)["Token"]
    assert isinstance(token, str) and re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", token), (
        "GetOpenIdToken did not return a token of three dot-separated segments"
    )
    sts_public = ctx.client("sts", config=Config(signature_version=UNSIGNED))
    session = ctx.unique_name("sim2real-crole-")
    assumed = _patiently(lambda: sts_public.assume_role_with_web_identity(
        RoleArn=wide_arn, RoleSessionName=session, WebIdentityToken=token),
        ("InvalidIdentityToken",))
    assert assumed["AssumedRoleUser"]["Arn"].endswith(f":assumed-role/{wide_name}/{session}"), (
        "STS did not assume the authenticated role for the guest's own pool token"
    )

    after = anon.get_credentials_for_identity(IdentityId=guest)
    assert after["IdentityId"] == guest, "the refused request moved the guest to another identity"
    assert _session_arn(ctx, after).endswith(f":assumed-role/{guest_name}/{_ROLE_SESSION}"), (
        "after the refused request the guest no longer signs as the unauthenticated role"
    )
    view = ci.describe_identity(IdentityId=guest)
    assert not view.get("Logins"), f"the guest identity gained logins {view.get('Logins')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
