"""narrowing-first-auth-factors-withdraws-email-otp-from-select-challenge."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'narrowing-first-auth-factors-withdraws-email-otp-from-select-challenge'
GROUP = 'choice-based-sign-in'
SERVICES = ['cognito-idp']

_MAILBOX = "success@simulator.amazonses.com"


def _ignore_gone(undo, *gone: str):
    """Cleanup wrapper: only the listed not-found codes count as already deleted."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _go


def _offered(idp, client_id: str, username: str) -> list:
    """The AvailableChallenges a USERNAME-only USER_AUTH request receives."""
    resp = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": username}
    )
    assert resp.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"a USER_AUTH request without PREFERRED_CHALLENGE answered {resp.get('ChallengeName')!r}"
    )
    return list(resp.get("AvailableChallenges") or [])


def _offered_until(ctx, idp, client_id: str, username: str, want_email: bool) -> list:
    """Poll the offered challenges until EMAIL_OTP's presence matches ``want_email``."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + cap
    for _ in range(10):
        got = _offered(idp, client_id, username)
        if ("EMAIL_OTP" in got) == want_email:
            return got
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(
        f"after the policy update, EMAIL_OTP offered should be {want_email}; last offer was {got!r}"
    )


def _stored_until(idp, pool_id: str, want: list) -> list:
    """Read the stored first factors until they equal ``want``, for at most ten reads."""
    for _ in range(10):
        pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        got = pool["Policies"]["SignInPolicy"]["AllowedFirstAuthFactors"]
        if got == want:
            break
        time.sleep(2)
    return got


def _set_factors(idp, pool_id: str, factors: list) -> None:
    idp.update_user_pool(
        UserPoolId=pool_id,
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": factors}},
        UserPoolTags={"sim2real": CHECK},
    )


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Removing EMAIL_OTP from a pool's AllowedFirstAuthFactors withdraws it from the challenges an
    existing user is offered at SELECT_CHALLENGE, and adding it back offers it again.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-factors-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "EMAIL_OTP"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an Id not of the form {ctx.region}_<alphanumeric>, {len(pool_id)} chars"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="choice-client",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId outside [\\w+]{{1,128}}, {len(client_id)} chars"
    )

    username = f"member-{uuid.uuid4().hex[:10]}"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username,
                                Password=f"Qz7!{uuid.uuid4().hex}", Permanent=True)

    first = _offered(idp, client_id, username)
    assert {"PASSWORD", "EMAIL_OTP"} <= set(first), (
        f"with PASSWORD and EMAIL_OTP allowed, a verified-email user should be offered both: {first!r}"
    )

    _set_factors(idp, pool_id, ["PASSWORD"])
    stored = _stored_until(idp, pool_id, ["PASSWORD"])
    assert stored == ["PASSWORD"], f"DescribeUserPool after narrowing shows {stored!r}"
    narrowed = _offered_until(ctx, idp, client_id, username, want_email=False)
    assert "PASSWORD" in narrowed, f"PASSWORD should still be offered after narrowing: {narrowed!r}"

    _set_factors(idp, pool_id, ["PASSWORD", "EMAIL_OTP"])
    widened = _offered_until(ctx, idp, client_id, username, want_email=True)
    assert set(widened) == set(first), (
        f"re-allowing EMAIL_OTP should restore the first offer {first!r}, got {widened!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
