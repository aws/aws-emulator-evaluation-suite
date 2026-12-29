"""change-password-empty-old-password-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-empty-old-password-rejected"
GROUP = "validation"
SERVICES = ["iam"]

# Four distinct passwords mixing every character class, so any account password policy is met.
_FIRST = "Qz8&dLw3!Hn5^Ty0"
_SECOND = "Gm2*vRp7@Xc4%Bk9"
_THIRD = "Js6#eNf1$Wq8&Ua3"
_FOURTH = "Yh4!kTr9#Pz2@Lc7"
_WRONG_OLD = (
    "Either the new password does not conform to the account password policy "
    "or the old password was incorrect."
)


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


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response["Error"]
        return error.get("Code", ""), error.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _once_settled(call, settling, what: str, deadline_s: float):
    """Run ``call``, retrying only an error ``settling`` reads as a fresh key, grant or login
    profile still settling, for at most 10 attempts within ``deadline_s`` seconds."""
    deadline = time.monotonic() + deadline_s
    delay = 1.5
    attempt = 1
    while True:
        try:
            return call()
        except ClientError as exc:
            if not settling(exc.response["Error"]):
                raise
            if attempt == 10 or time.monotonic() + delay > deadline:
                raise AssertionError(f"{what} was still refused when its wait ran out: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
        attempt += 1


def _wait_s(ctx) -> float:
    """Up to two minutes for one settling wait, and never more than a third of what is left."""
    left = ctx.time_left()
    return 120.0 if left is None else min(120.0, left / 3)


def _key_or_grant_settling(error: dict) -> bool:
    """A fresh access key not yet known, or its inline grant not yet in effect."""
    return error.get("Code") in ("InvalidClientTokenId", "AccessDenied")


def _password_change_settling(error: dict) -> bool:
    """A fresh login profile or grant still settling; the wrong-old-password refusal never is."""
    if error.get("Code") == "EntityTemporarilyUnmodifiable":
        return True
    return error.get("Code") == "AccessDenied" and error.get("Message") != _WRONG_OLD


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ChangePassword refuses an empty OldPassword as shorter than its 1-character minimum, while a
    1-character OldPassword clears that bound and is refused only as the wrong password; the
    user's real current password is accepted and the change sticks.
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-cpmin-")
    iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))

    grant = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:ChangePassword", "iam:GetLoginProfile"],
            "Resource": f"arn:aws:iam::{ctx.account}:user/{user}",
        }],
    })
    iam.put_user_policy(UserName=user, PolicyName="self-password", PolicyDocument=grant)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user, PolicyName="self-password"), "NoSuchEntity"
    ))

    iam.create_login_profile(UserName=user, Password=_FIRST, PasswordResetRequired=False)
    ctx.on_cleanup(_teardown(lambda: iam.delete_login_profile(UserName=user), "NoSuchEntity"))

    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id), "NoSuchEntity"
    ))
    # The SDK's own length check is off so the empty value reaches the service.
    me = ctx.client(
        "iam",
        config=Config(parameter_validation=False),
        creds={"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]},
    )

    # The user can read its own login profile once its key and inline grant are in effect.
    seen = _once_settled(
        lambda: me.get_login_profile(UserName=user),
        _key_or_grant_settling,
        "GetLoginProfile signed by the user",
        _wait_s(ctx),
    )
    assert seen["LoginProfile"]["UserName"] == user, (
        f"GetLoginProfile answered for {seen['LoginProfile']['UserName']!r}"
    )

    # Positive control: the real current password is accepted (a fresh login profile or grant
    # may still be settling for a moment).
    _once_settled(
        lambda: me.change_password(OldPassword=_FIRST, NewPassword=_SECOND),
        _password_change_settling,
        "ChangePassword with the current password",
        _wait_s(ctx),
    )

    code, message = _refused(lambda: me.change_password(OldPassword="", NewPassword=_THIRD))
    # An empty value breaks both the character pattern and the minimum length; AWS lists the two
    # violations in either order, so the message is compared as its header and its set of clauses.
    head = "2 validation errors detected: "
    clauses = {
        "Value at 'oldPassword' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\u0009\\u000A\\u000D\\u0020-\\u00FF]+",
        "Value at 'oldPassword' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1",
    }
    assert code == "ValidationError", f"an empty OldPassword was refused with {code!r}: {message!r}"
    assert message.startswith(head) and set(message[len(head):].split("; ")) == clauses, (
        f"an empty OldPassword was refused with the message {message!r}"
    )

    # One character is inside the bound, so the request reaches the password comparison.
    got = _refused(lambda: me.change_password(OldPassword="Q", NewPassword=_THIRD))
    assert got == (
        "AccessDenied",
        _WRONG_OLD,
    ), f"a 1-character wrong OldPassword was refused with {got!r}"

    # Neither refusal changed the password: the second one is still current and is accepted.
    me.change_password(OldPassword=_SECOND, NewPassword=_THIRD)

    got = _refused(lambda: me.change_password(OldPassword=_SECOND, NewPassword=_FOURTH))
    assert got == (
        "AccessDenied",
        _WRONG_OLD,
    ), f"the replaced password was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
