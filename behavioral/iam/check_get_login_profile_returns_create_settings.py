"""get-login-profile-returns-create-settings."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-login-profile-returns-create-settings"
GROUP = "login-profile"
SERVICES = ["iam"]

_SEVEN_DAYS_S = 7 * 24 * 3600


def _password() -> str:
    """A long password with every character class, so any account password policy accepts it."""
    return "Qz7!" + secrets.token_urlsafe(30) + "xW3#"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _user(ctx, iam, suffix: str) -> str:
    name = ctx.unique_name(f"sim2real-lpset-{suffix}-")
    iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda u=name: iam.delete_user(UserName=u), "NoSuchEntity"))
    return name


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetLoginProfile returns the UserName, PasswordResetRequired and MaxSigninSessionDuration that
    CreateLoginProfile set, reads PasswordResetRequired false when the create omits it, and
    reports the profile gone once it is deleted.
    """
    iam = ctx.client("iam")

    set_user = _user(ctx, iam, "set")
    created = iam.create_login_profile(
        UserName=set_user, Password=_password(), PasswordResetRequired=True,
        MaxSigninSessionDuration=_SEVEN_DAYS_S,
    )["LoginProfile"]
    ctx.on_cleanup(_teardown(
        lambda u=set_user: iam.delete_login_profile(UserName=u), "NoSuchEntity"))

    got = iam.get_login_profile(UserName=set_user)["LoginProfile"]
    assert got["UserName"] == set_user, f"GetLoginProfile UserName is {got.get('UserName')!r}"
    assert got.get("PasswordResetRequired") is True, (
        f"GetLoginProfile PasswordResetRequired is {got.get('PasswordResetRequired')!r}, "
        "expected True as created"
    )
    assert got.get("MaxSigninSessionDuration") == _SEVEN_DAYS_S, (
        f"GetLoginProfile MaxSigninSessionDuration is {got.get('MaxSigninSessionDuration')!r}, "
        f"expected {_SEVEN_DAYS_S} as created"
    )
    assert got["CreateDate"] == created["CreateDate"], (
        f"GetLoginProfile CreateDate {got['CreateDate']!r} differs from the create's "
        f"{created['CreateDate']!r}"
    )

    plain_user = _user(ctx, iam, "plain")
    iam.create_login_profile(UserName=plain_user, Password=_password())
    ctx.on_cleanup(_teardown(
        lambda u=plain_user: iam.delete_login_profile(UserName=u), "NoSuchEntity"))
    plain = iam.get_login_profile(UserName=plain_user)["LoginProfile"]
    assert plain.get("PasswordResetRequired") is False, (
        f"a profile created without PasswordResetRequired reads it as "
        f"{plain.get('PasswordResetRequired')!r}, expected False"
    )

    iam.delete_login_profile(UserName=set_user)
    got = _refusal(lambda: iam.get_login_profile(UserName=set_user))
    assert got == ("NoSuchEntity", f"Login Profile for User {set_user} cannot be found."), (
        f"GetLoginProfile after the delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
