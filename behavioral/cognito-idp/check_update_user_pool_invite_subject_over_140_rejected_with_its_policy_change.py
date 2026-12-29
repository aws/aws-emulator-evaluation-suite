"""update-user-pool-invite-subject-over-140-rejected-with-its-policy-change."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-user-pool-invite-subject-over-140-rejected-with-its-policy-change'
GROUP = 'validation'
SERVICES = ['cognito-idp']

_SUBJECT_LIMIT = 140
_STRICT_LENGTH = 12
_SHORT_PASSWORD = "Kq7#mR2!vx"
_LONG_PASSWORD = "Kq7#mR2!vxPz"
_INVITE_BODY = "Hi {username}, sign in with {####} to get started"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _described_once_applied(ctx, idp, pool_id: str, applied) -> dict:
    """DescribeUserPool, re-read until ``applied(pool)`` holds or a bounded deadline passes."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        if applied(pool) or time.monotonic() > deadline:
            return pool
        time.sleep(1)


def _subject(length: int) -> str:
    """An invitation subject of exactly ``length`` characters."""
    words = "Your new workspace sign-in is ready, open this note for the details. "
    text = (words * (length // len(words) + 1))[:length]
    assert len(text) == length, f"built a subject of {len(text)} characters, wanted {length}"
    return text


def _update_request(pool_id: str, subject: str) -> dict:
    """One UpdateUserPool request: a stricter password length and an invitation template."""
    return {
        "UserPoolId": pool_id,
        "Policies": {
            "PasswordPolicy": {
                "MinimumLength": _STRICT_LENGTH,
                "RequireUppercase": True,
                "RequireLowercase": True,
                "RequireNumbers": True,
                "RequireSymbols": True,
                "TemporaryPasswordValidityDays": 7,
            }
        },
        "AdminCreateUserConfig": {
            "AllowAdminCreateUserOnly": True,
            "InviteMessageTemplate": {"EmailSubject": subject, "EmailMessage": _INVITE_BODY},
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateUserPool refuses a 141-character invitation subject and applies no part of the request,
    so the password length it carried is not enforced; at 140 characters both changes take effect
    and the user pool then refuses a password shorter than the new minimum.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cidp-invpol-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    user = ctx.unique_name("sim2real-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    # Positive control: under the default eight-character minimum the ten-character password is accepted.
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SHORT_PASSWORD, Permanent=True)

    before = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    over = _subject(_SUBJECT_LIMIT + 1)
    got = _refusal(lambda: idp.update_user_pool(**_update_request(pool_id, over)))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at "
        "'adminCreateUserConfig.inviteMessageTemplate.emailSubject' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_SUBJECT_LIMIT}",
    )
    assert got == want, f"141-character invitation subject: expected {want!r}, got {got!r}"

    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    kept = pool["Policies"]["PasswordPolicy"]["MinimumLength"]
    assert kept == 8, f"the refused request still changed MinimumLength to {kept!r}; expected the default 8"
    stored = pool.get("AdminCreateUserConfig", {}).get("InviteMessageTemplate", {}).get("EmailSubject")
    assert stored is None, f"the refused request left an invitation subject of {stored!r}; expected none"
    admin_only = pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"]
    assert admin_only is False, f"the refused request still set AllowAdminCreateUserOnly to {admin_only!r}"
    for section in ("Policies", "AdminCreateUserConfig"):
        assert pool.get(section) == before.get(section), (
            f"the refused request changed {section}: {before.get(section)!r} became {pool.get(section)!r}"
        )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SHORT_PASSWORD, Permanent=True)

    at_limit = _subject(_SUBJECT_LIMIT)
    idp.update_user_pool(**_update_request(pool_id, at_limit))
    pool = _described_once_applied(
        ctx, idp, pool_id, lambda p: p["Policies"]["PasswordPolicy"]["MinimumLength"] == _STRICT_LENGTH
    )
    stored = pool["AdminCreateUserConfig"]["InviteMessageTemplate"]["EmailSubject"]
    assert stored == at_limit, f"the 140-character subject described back as {stored!r}"
    applied = pool["Policies"]["PasswordPolicy"]["MinimumLength"]
    assert applied == _STRICT_LENGTH, f"MinimumLength after the accepted update is {applied!r}, expected {_STRICT_LENGTH}"

    got = _refusal(
        lambda: idp.admin_set_user_password(
            UserPoolId=pool_id, Username=user, Password=_SHORT_PASSWORD, Permanent=True
        )
    )
    want = ("InvalidPasswordException", "Password does not conform to policy: Password not long enough")
    assert got == want, f"ten-character password under a twelve-character minimum: expected {want!r}, got {got!r}"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_LONG_PASSWORD, Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
    assert status == "CONFIRMED", f"after a permanent password the user status is {status!r}, expected 'CONFIRMED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
