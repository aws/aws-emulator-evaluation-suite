"""change-password-old-password-outside-latin1-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-old-password-outside-latin1-rejected"
GROUP = "validation"
SERVICES = ["iam"]

# U+00FF is the last character the password pattern admits; U+0100 is the first it refuses.
_INSIDE = "ÿ"
_OUTSIDE = "Ā"
_FIRST = f"Lat1n-Edge-{_INSIDE}-Pass-4821#"
_SECOND = "Second-Edge-Pass-7305$q"
_THIRD = "Third-Edge-Pass-9164%w"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _once_authorized(fn, what: str):
    """Call ``fn`` until a fresh access key and inline policy take effect; at most ten attempts."""
    seen = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            seen = exc
        time.sleep(min(1.5 * (2**attempt), 12.0))
    raise AssertionError(f"{what} was not authorized within 10 attempts: {seen}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ChangePassword refuses an OldPassword holding U+0100 with a pattern ValidationError and leaves
    the password unchanged, while the true current password holding U+00FF is accepted as OldPassword.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-cpl1-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    user_arn = f"arn:aws:iam::{ctx.account}:user/{user}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:GetUser", "iam:ChangePassword"],
                       "Resource": user_arn}],
    }
    iam.put_user_policy(UserName=user, PolicyName="self-password", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="self-password"), "NoSuchEntity"))

    iam.create_login_profile(UserName=user, Password=_FIRST, PasswordResetRequired=False)
    ctx.on_cleanup(_teardown(lambda: iam.delete_login_profile(UserName=user), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"))
    as_user = ctx.client("iam", creds={"aws_access_key_id": key_id,
                                       "aws_secret_access_key": key["SecretAccessKey"]})
    who = _once_authorized(lambda: as_user.get_user(UserName=user), "GetUser as the user")
    assert who["User"]["UserName"] == user, f"GetUser named {who['User']['UserName']!r}"

    # The current password with its one Latin-1 character swapped for the next code point.
    outside = _FIRST.replace(_INSIDE, _OUTSIDE)
    code, message = _refused(lambda: as_user.change_password(OldPassword=outside, NewPassword=_SECOND))
    assert code == "ValidationError", f"OldPassword with U+0100 refused with code {code!r}"
    assert message == (
        "1 validation error detected: Value at 'oldPassword' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\u0009\\u000A\\u000D\\u0020-\\u00FF]+"
    ), f"OldPassword with U+0100 refused with message {message!r}"

    # The refused call changed nothing: the U+00FF password is still current and is accepted.
    _once_authorized(
        lambda: as_user.change_password(OldPassword=_FIRST, NewPassword=_SECOND),
        "ChangePassword with the current U+00FF password",
    )
    # The accepted call stored the new password: it is now the one ChangePassword takes as old.
    _once_authorized(
        lambda: as_user.change_password(OldPassword=_SECOND, NewPassword=_THIRD),
        "ChangePassword with the password just set",
    )
    profile = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert profile["UserName"] == user, f"login profile belongs to {profile['UserName']!r}"
    assert profile.get("PasswordResetRequired") is False, (
        f"PasswordResetRequired after the changes was {profile.get('PasswordResetRequired')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
