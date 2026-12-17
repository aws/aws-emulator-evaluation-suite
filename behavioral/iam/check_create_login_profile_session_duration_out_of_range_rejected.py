"""create-login-profile-session-duration-out-of-range-rejected."""
from __future__ import annotations

import secrets

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-login-profile-session-duration-out-of-range-rejected"
GROUP = "login-profile"
SERVICES = ["iam"]

_MIN_S = 3600
_MAX_S = 7776000


def _password() -> str:
    """A long password with every character class, so any account password policy accepts it."""
    return "Hk4%" + secrets.token_urlsafe(30) + "pR8&"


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


def _range_message(value: int) -> str:
    return (
        "1 validation error detected: Value at 'maxSigninSessionDuration' failed to "
        f"satisfy constraint: Member must have value {'greater' if value < _MIN_S else 'less'} "
        f"than or equal to {_MIN_S if value < _MIN_S else _MAX_S}"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLoginProfile refuses a MaxSigninSessionDuration one second outside 3600..7776000 and
    creates no profile, while the bounds themselves are accepted and read back.
    """
    # The SDK checks the lower bound itself; the service must be the one that refuses.
    iam = ctx.client("iam", config=Config(parameter_validation=False))
    user = ctx.unique_name("sim2real-lpdur-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_login_profile(UserName=u), "NoSuchEntity"))

    absent = ("NoSuchEntity", f"Login Profile for User {user} cannot be found.")
    for bad in (_MIN_S - 1, _MAX_S + 1):
        got = _refusal(lambda v=bad: iam.create_login_profile(
            UserName=user, Password=_password(), MaxSigninSessionDuration=v))
        assert got == ("ValidationError", _range_message(bad)), (
            f"MaxSigninSessionDuration={bad} answered {got!r}"
        )
        after = _refusal(lambda: iam.get_login_profile(UserName=user))
        assert after == absent, f"after the refused {bad} create, GetLoginProfile answered {after!r}"

    iam.create_login_profile(UserName=user, Password=_password(), MaxSigninSessionDuration=_MIN_S)
    got = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert got.get("MaxSigninSessionDuration") == _MIN_S, (
        f"a profile created at the lower bound reads MaxSigninSessionDuration "
        f"{got.get('MaxSigninSessionDuration')!r}, expected {_MIN_S}"
    )

    iam.update_login_profile(UserName=user, MaxSigninSessionDuration=_MAX_S)
    got = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert got.get("MaxSigninSessionDuration") == _MAX_S, (
        f"after an update to the upper bound MaxSigninSessionDuration reads "
        f"{got.get('MaxSigninSessionDuration')!r}, expected {_MAX_S}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
