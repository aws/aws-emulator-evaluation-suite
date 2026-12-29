"""update-user-pool-verification-subject-over-140-rejected-with-its-sign-up-lockout."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-user-pool-verification-subject-over-140-rejected-with-its-sign-up-lockout'
GROUP = 'validation'
SERVICES = ['cognito-idp']

_SUBJECT_LIMIT = 140
_PASSWORD = "Jx3%uPa7@cWe"
_CODE_BODY = "Enter {####} on the confirmation screen"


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


def _settled(ctx, idp, pool_id: str, applied) -> dict:
    """DescribeUserPool, read again until ``applied(pool)`` holds or a bounded deadline passes."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
        if applied(pool) or time.monotonic() > deadline:
            return pool
        time.sleep(1)


def _subject(length: int) -> str:
    """A code-form verification subject of exactly ``length`` characters."""
    words = "Here is the one-time code that confirms your registration with us. "
    text = (words * (length // len(words) + 1))[:length]
    assert len(text) == length, f"built a subject of {len(text)} characters, wanted {length}"
    return text


def _lockout_request(pool_id: str, subject: str) -> dict:
    """One UpdateUserPool request closing self sign-up and setting the verification subject."""
    return {
        "UserPoolId": pool_id,
        "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": True},
        "VerificationMessageTemplate": {
            "DefaultEmailOption": "CONFIRM_WITH_CODE",
            "EmailSubject": subject,
            "EmailMessage": _CODE_BODY,
        },
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateUserPool refuses a 141-character verification subject and applies none of the request,
    so self sign-up stays open; at 140 characters the admin-only setting lands with it and SignUp
    is refused without creating the user.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cidp-vsubj-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-behav-cidp-app-")
    )["UserPoolClient"]["ClientId"]

    def sign_up(username: str):
        return idp.sign_up(ClientId=client_id, Username=username, Password=_PASSWORD)

    before = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["VerificationMessageTemplate"]
    over = _subject(_SUBJECT_LIMIT + 1)
    got = _refusal(lambda: idp.update_user_pool(**_lockout_request(pool_id, over)))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at "
        "'verificationMessageTemplate.emailSubject' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_SUBJECT_LIMIT}",
    )
    assert got == want, f"141-character verification subject: expected {want!r}, got {got!r}"

    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    admin_only = pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"]
    assert admin_only is False, f"the refused request still set AllowAdminCreateUserOnly to {admin_only!r}"
    template = pool["VerificationMessageTemplate"]
    assert template.get("EmailSubject") == before.get("EmailSubject"), (
        f"the refused request changed the verification subject from {before.get('EmailSubject')!r} "
        f"to {template.get('EmailSubject')!r}"
    )
    assert template == before, f"the refused request changed VerificationMessageTemplate to {template!r}"
    early = ctx.unique_name("sim2real-open-")
    opened = sign_up(early)
    assert opened["UserConfirmed"] is False, f"self sign-up while open: UserConfirmed {opened['UserConfirmed']!r}"
    status = idp.admin_get_user(UserPoolId=pool_id, Username=early)["UserStatus"]
    assert status == "UNCONFIRMED", f"the self-signed-up user is {status!r}, expected 'UNCONFIRMED'"

    at_limit = _subject(_SUBJECT_LIMIT)
    idp.update_user_pool(**_lockout_request(pool_id, at_limit))
    pool = _settled(ctx, idp, pool_id, lambda p: p["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True)
    admin_only = pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"]
    assert admin_only is True, f"AllowAdminCreateUserOnly after the accepted update is {admin_only!r}"
    stored = pool["VerificationMessageTemplate"]["EmailSubject"]
    assert stored == at_limit, f"the 140-character subject described back as {stored!r}"

    late = ctx.unique_name("sim2real-closed-")
    got = _refusal(lambda: sign_up(late))
    want = ("NotAuthorizedException", "SignUp is not permitted for this user pool")
    assert got == want, f"self sign-up in an admin-only pool: expected {want!r}, got {got!r}"
    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=late))
    want = ("UserNotFoundException", "User does not exist.")
    assert absent == want, f"after the refused sign-up AdminGetUser gave {absent!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
