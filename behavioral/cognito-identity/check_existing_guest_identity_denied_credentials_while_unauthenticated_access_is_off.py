"""existing-guest-identity-denied-credentials-while-unauthenticated-access-is-off."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError
from botocore import UNSIGNED

from behavioral_harness import tags

CHECK = "existing-guest-identity-denied-credentials-while-unauthenticated-access-is-off"
GROUP = "guest-access-toggle"
SERVICES = ["cognito-identity"]

_ISSUER = "cognito-identity.amazonaws.com"
_GUEST_SESSION = "CognitoIdentityCredentials"
_OFF_MESSAGE = "Unauthenticated access is not supported for this identity pool."


def _region_id(ctx, value, what: str) -> str:
    """``value`` once it fully matches the ``<region>:<uuid>`` form Cognito identity ids take."""
    assert isinstance(value, str) and re.fullmatch(
        rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}", value), (
        f"{what} {value!r} is not of the form <region>:<uuid>"
    )
    return value


def _teardown(undo, *missing: str):
    """Cleanup calling ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in missing:
                return
            raise

    return run_undo


def _backoff(call, expected: tuple[str, ...], tries: int = 8):
    """``call()`` retried with exponential backoff while it raises one of ``expected``."""
    nap = 1.0
    for k in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in expected or k == tries - 1:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal_until(call, budget_s: float) -> tuple[str, str]:
    """(code, message) of the first refusal ``call`` answers within ``budget_s``; raises if none."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the call was still accepted {budget_s:.0f}s after the change")
        time.sleep(2.0)


def _guest_role(ctx, iam, pool: str) -> tuple[str, str]:
    """(name, arn) of a role the pool's unauthenticated identities may assume."""
    name = ctx.unique_name("sim2real-gtoggle-")
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": _ISSUER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {f"{_ISSUER}:aud": pool},
                "ForAnyValue:StringLike": {f"{_ISSUER}:amr": "unauthenticated"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _role_of(ctx, answer: dict) -> str:
    """The STS caller ARN of the vended credentials."""
    keys = answer["Credentials"]
    sts = ctx.client("sts", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return _backoff(sts.get_caller_identity, ("InvalidClientTokenId",))["Arn"]


def _set_guest_access(ci, pool: str, name: str, allowed: bool) -> None:
    """Turn AllowUnauthenticatedIdentities on or off, keeping the pool's name."""
    ci.update_identity_pool(
        IdentityPoolId=pool, IdentityPoolName=name, AllowUnauthenticatedIdentities=allowed,
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A guest identity issued while unauthenticated access was on is refused credentials
    (NotAuthorizedException) once the pool turns it off, keeps existing, and vends again when it is
    turned back on.
    """
    iam = ctx.client("iam")
    ci = ctx.client("cognito-identity")
    caller = ctx.client("cognito-identity", config=Config(signature_version=UNSIGNED))

    pool_name = ctx.unique_name("sim2real_gtoggle").replace("-", "_")
    pool = _region_id(ctx, ci.create_identity_pool(
        IdentityPoolName=pool_name, AllowUnauthenticatedIdentities=True,
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"], "IdentityPoolId")
    ctx.on_cleanup(_teardown(lambda: ci.delete_identity_pool(IdentityPoolId=pool),
                             "ResourceNotFoundException"))
    role_name, role_arn = _guest_role(ctx, iam, pool)
    _backoff(lambda: ci.set_identity_pool_roles(
        IdentityPoolId=pool, Roles={"unauthenticated": role_arn}),
        ("InvalidParameterException", "AccessDeniedException"))

    guest = _region_id(ctx, caller.get_id(IdentityPoolId=pool)["IdentityId"], "IdentityId")
    first = _backoff(lambda: caller.get_credentials_for_identity(IdentityId=guest),
                     ("InvalidIdentityPoolConfigurationException",))
    assert _role_of(ctx, first).endswith(f":assumed-role/{role_name}/{_GUEST_SESSION}"), (
        "with guest access on, the guest identity does not vend the unauthenticated role"
    )

    _set_guest_access(ci, pool, pool_name, False)
    left = ctx.time_left()
    left = 300.0 if left is None else left
    refused = _refusal_until(lambda: caller.get_credentials_for_identity(IdentityId=guest),
                             max(10.0, min(120.0, left - 60.0)))
    assert refused == ("NotAuthorizedException", _OFF_MESSAGE), (
        f"with guest access off, the existing guest identity answered {refused!r}"
    )
    still = ci.describe_identity(IdentityId=guest)
    assert still["IdentityId"] == guest and not still.get("Logins"), (
        f"turning guest access off changed the identity: logins {still.get('Logins')!r}"
    )
    described = ci.describe_identity_pool(IdentityPoolId=pool)
    assert described["AllowUnauthenticatedIdentities"] is False, (
        f"the pool reads AllowUnauthenticatedIdentities={described['AllowUnauthenticatedIdentities']!r}"
    )

    _set_guest_access(ci, pool, pool_name, True)
    restored = _backoff(lambda: caller.get_credentials_for_identity(IdentityId=guest),
                        ("NotAuthorizedException",))
    assert restored["IdentityId"] == guest, "turning guest access back on moved the identity"
    assert _role_of(ctx, restored).endswith(f":assumed-role/{role_name}/{_GUEST_SESSION}"), (
        "with guest access back on, the identity does not vend the unauthenticated role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
