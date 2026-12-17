"""change-password-old-password-over-128-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-old-password-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["iam"]

# 128 characters drawing on upper case, lower case, digits and symbols.
_CURRENT = "Kp4#wQ9!" * 16
_SECOND = "Rt7%mZ2&" * 4
_THIRD = "Vb5*nH8@" * 4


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected ChangePassword to be refused, but it succeeded: {result!r}")


def _until_authorized(fn, what: str):
    """Retry ``fn`` while a new key or inline policy is not yet honoured; ten tries at most."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            last = exc
        time.sleep(min(2.0 * (2**attempt), 15.0))
    raise AssertionError(f"{what} was still not authorized after 10 attempts: {last}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ChangePassword refuses a 129-character OldPassword with a length validation error and keeps
    the password, while the user's exact 128-character current password is accepted as OldPassword.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-cpw-len-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    own_arn = f"arn:aws:iam::{ctx.account}:user/{user}"
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:ChangePassword", "iam:GetUser"],
             "Resource": own_arn},
        ],
    }
    iam.put_user_policy(UserName=user, PolicyName="own-password", PolicyDocument=json.dumps(document))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="own-password"),
                  "NoSuchEntity")
    )

    assert len(_CURRENT) == 128, f"current password length {len(_CURRENT)!r}"
    iam.create_login_profile(UserName=user, Password=_CURRENT, PasswordResetRequired=False)
    ctx.on_cleanup(_teardown(lambda: iam.delete_login_profile(UserName=user), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity")
    )
    as_user = ctx.client(
        "iam",
        creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]},
    )
    me = _until_authorized(lambda: as_user.get_user(UserName=user), "GetUser as the new user")
    assert me["User"]["UserName"] == user, f"GetUser answered for {me['User']['UserName']!r}"

    # One character past the bound: the first 128 characters are the true current password.
    over = _CURRENT + "Z"
    code, message = _refusal(
        lambda: as_user.change_password(OldPassword=over, NewPassword=_SECOND)
    )
    assert (code, message) == (
        "ValidationError",
        "1 validation error detected: Value at 'oldPassword' failed to satisfy constraint: "
        "Member must have length less than or equal to 128",
    ), f"129-character OldPassword refused with {(code, message)!r}"

    # At the bound: the refused call left the 128-character password current, so it is accepted.
    _until_authorized(
        lambda: as_user.change_password(OldPassword=_CURRENT, NewPassword=_SECOND),
        "ChangePassword with the 128-character current password",
    )

    # The accepted change took effect: the new password is now the one ChangePassword accepts.
    as_user.change_password(OldPassword=_SECOND, NewPassword=_THIRD)
    profile = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert profile["UserName"] == user, f"login profile names {profile['UserName']!r}"
    assert profile.get("PasswordResetRequired") is False, (
        f"PasswordResetRequired after the changes: {profile.get('PasswordResetRequired')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
