"""update-login-profile-password-over-128-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-login-profile-password-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["iam"]

# Each password mixes upper case, lower case, digits and symbols.
_FIRST = "Hw6^dLs3-Tq"
_SECOND = "Jc2+eNv7=Yr"
_AT_LIMIT = "Gx9~bPk4" * 16
_THIRD = "Uf5_hMw8,Za"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) the call is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error.get("Code", ""), error.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _once_visible(fn, what: str):
    """Call ``fn`` until a new access key and its inline policy are honoured; ten attempts."""
    delay = 1.0
    last = None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            last = exc
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError(f"{what} still unauthorized after 10 attempts: {last}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateLoginProfile refuses a 129-character password and keeps the old one, while a
    128-character replacement is stored whole: the user then changes it by quoting all 128.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-ulp-")
    created = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    user_arn = created["Arn"]
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user}", f"user ARN {user_arn!r}"

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:ChangePassword", "iam:GetUser"],
             "Resource": user_arn}
        ],
    }
    iam.put_user_policy(
        UserName=user, PolicyName="self-password", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="self-password"),
                  "NoSuchEntity")
    )
    iam.create_login_profile(UserName=user, Password=_FIRST, PasswordResetRequired=False)
    ctx.on_cleanup(_teardown(lambda: iam.delete_login_profile(UserName=user), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id),
                  "NoSuchEntity")
    )
    as_user = ctx.client(
        "iam", creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}
    )
    seen = _once_visible(lambda: as_user.get_user(UserName=user), "GetUser with the user's key")
    assert seen["User"]["UserName"] == user, f"GetUser named {seen['User']['UserName']!r}"

    over = _AT_LIMIT + "k"
    assert len(_AT_LIMIT) == 128 and len(over) == 129, f"lengths {len(_AT_LIMIT)}, {len(over)}"
    got = _refused(lambda: iam.update_login_profile(UserName=user, Password=over))
    assert got == (
        "ValidationError",
        "1 validation error detected: Value at 'password' failed to satisfy constraint: "
        "Member must have length less than or equal to 128",
    ), f"129-character password refused with {got!r}"

    # The refused update left the first password in place: the user changes it by quoting it.
    _once_visible(
        lambda: as_user.change_password(OldPassword=_FIRST, NewPassword=_SECOND),
        "ChangePassword with the user's key",
    )

    iam.update_login_profile(UserName=user, Password=_AT_LIMIT)
    # The whole 128-character value was stored: quoting it as the old password is accepted.
    _once_visible(
        lambda: as_user.change_password(OldPassword=_AT_LIMIT, NewPassword=_THIRD),
        "ChangePassword with the 128-character password",
    )

    profile = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert profile["UserName"] == user, f"login profile names {profile['UserName']!r}"
    assert profile.get("PasswordResetRequired") is False, (
        f"PasswordResetRequired is {profile.get('PasswordResetRequired')!r}, expected False"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
