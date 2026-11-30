"""admin-confirm-sign-up-oversized-client-metadata-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-confirm-sign-up-oversized-client-metadata-key-rejected"
GROUP = "sign-up"
SERVICES = ["cognito-idp"]

_KEY_LIMIT = 131072
_POOL_GONE = ("ResourceNotFoundException",)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ClientMetadata key one character past 131072 is refused by length validation, while a
    key at the limit passes it and meets the user-status rule; the user's status never changes.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-confirm-meta-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), *_POOL_GONE))

    username = "metadata-subject"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", *_POOL_GONE))
    before = _status(idp, pool_id, username)
    assert before == "FORCE_CHANGE_PASSWORD", f"a suppressed admin-created user starts as {before!r}"

    oversized_key = "k" * (_KEY_LIMIT + 1)
    code, message = _refusal(lambda: raw.admin_confirm_sign_up(
        UserPoolId=pool_id, Username=username, ClientMetadata={oversized_key: "v"}))
    expected = (
        f"1 validation error detected: Value '{{{oversized_key}=v}}' at 'clientMetadata' failed "
        "to satisfy constraint: Map keys must satisfy constraint: [Member must have length less "
        f"than or equal to {_KEY_LIMIT}, Member must have length greater than or equal to 0]"
    )
    # The message echoes the whole key, so a mismatch is quoted by its length and its ends.
    assert (code, message) == ("InvalidParameterException", expected), (
        f"a {_KEY_LIMIT + 1}-character metadata key was refused with {code!r}, a "
        f"{len(message)}-character message {message[:60]!r} ... {message[-200:]!r}"
    )
    after_oversized = _status(idp, pool_id, username)
    assert after_oversized == before, (
        f"the refused confirmation moved the user from {before!r} to {after_oversized!r}"
    )

    code, message = _refusal(lambda: raw.admin_confirm_sign_up(
        UserPoolId=pool_id, Username=username,
        ClientMetadata={"k" * _KEY_LIMIT: "v"}))
    assert (code, message) == (
        "NotAuthorizedException",
        f"User cannot be confirmed. Current status is {before}",
    ), f"a {_KEY_LIMIT}-character metadata key on a {before} user gave {code!r}: {message!r}"
    after_limit = _status(idp, pool_id, username)
    assert after_limit == before, (
        f"the at-limit confirmation moved the user from {before!r} to {after_limit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
