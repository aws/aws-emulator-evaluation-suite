"""change-password-new-password-over-128-chars-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-new-password-over-128-chars-rejected"
GROUP = "validation"
SERVICES = ["iam"]

# Each password mixes upper case, lower case, digits and symbols.
_START = "Ne4?wKq7]Bd"
_LONGEST = "Sy3<jRc6" * 16
_AFTER = "Pm8>tWx2[Lg"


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


def _rejection(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets once the key is honoured; success raises."""
    pause = 1.0
    for _ in range(10):
        try:
            outcome = fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") not in ("InvalidClientTokenId", "AccessDenied"):
                return err.get("Code", ""), err.get("Message", "")
        else:
            raise AssertionError(f"ChangePassword accepted, a refusal expected: {outcome!r}")
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError("the new key was still not honoured after 10 tries")


def _when_honoured(fn, what: str):
    """Retry ``fn`` while IAM has not yet honoured a new key or policy; at most ten tries."""
    pause = 1.0
    error = None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidClientTokenId", "AccessDenied"):
                raise
            error = exc
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} was not authorized within 10 tries: {error}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user's ChangePassword refuses a 129-character NewPassword and leaves the password as it
    was, then accepts a 128-character one, which is stored whole and works as the next old one.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-cpn-")
    arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:user/{user}", f"CreateUser answered ARN {arn!r}"

    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["iam:ChangePassword", "iam:GetUser"],
                       "Resource": arn}],
    }
    iam.put_user_policy(UserName=user, PolicyName="change-own", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_user_policy(UserName=user, PolicyName="change-own"),
                  "NoSuchEntity")
    )
    iam.create_login_profile(UserName=user, Password=_START, PasswordResetRequired=False)
    ctx.on_cleanup(_teardown(lambda: iam.delete_login_profile(UserName=user), "NoSuchEntity"))

    access = iam.create_access_key(UserName=user)["AccessKey"]
    access_id = access["AccessKeyId"]
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_access_key(UserName=user, AccessKeyId=access_id),
                  "NoSuchEntity")
    )
    me = ctx.client(
        "iam",
        creds={"aws_access_key_id": access_id, "aws_secret_access_key": access["SecretAccessKey"]},
    )
    who = _when_honoured(lambda: me.get_user(), "GetUser signed with the new key")["User"]
    assert who["Arn"] == arn, f"the new key resolved to {who['Arn']!r}"

    too_long = _LONGEST + "s"
    assert (len(_LONGEST), len(too_long)) == (128, 129), f"{len(_LONGEST)}, {len(too_long)}"
    refusal = _rejection(lambda: me.change_password(OldPassword=_START, NewPassword=too_long))
    assert refusal == (
        "ValidationError",
        "1 validation error detected: Value at 'newPassword' failed to satisfy constraint: "
        "Member must have length less than or equal to 128",
    ), f"129-character NewPassword refused with {refusal!r}"

    # Still the starting password: quoting it is accepted, and the longest legal value is set.
    _when_honoured(
        lambda: me.change_password(OldPassword=_START, NewPassword=_LONGEST),
        "ChangePassword with the starting password",
    )
    # All 128 characters were kept: the full value is accepted as the old password.
    _when_honoured(
        lambda: me.change_password(OldPassword=_LONGEST, NewPassword=_AFTER),
        "ChangePassword with the 128-character password",
    )

    profile = iam.get_login_profile(UserName=user)["LoginProfile"]
    assert profile["UserName"] == user, f"GetLoginProfile names {profile['UserName']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
