"""update-user-pool-pool-name-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-user-pool-pool-name-outside-pattern-rejected'
GROUP = 'rename'
SERVICES = ['cognito-idp']

_SLASH_MESSAGE = (
    "1 validation error detected: Value '{value}' at 'poolName' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [\\w\\s+=,.@-]+"
)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; raises if the call succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateUserPool refuses a PoolName with a character outside [\\w\\s+=,.@-] and keeps the old
    name, while a new name built only from the allowed punctuation replaces it.
    """
    idp = ctx.client("cognito-idp")
    original = ctx.unique_name("sim2real-uup-name-")
    pool_id = idp.create_user_pool(
        PoolName=original, UserPoolTier="LITE", UserPoolTags={"sim2real": "rename"}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    slashed = f"{original}/v2"
    got = _refusal(lambda: idp.update_user_pool(
        UserPoolId=pool_id, PoolName=slashed, UserPoolTier="LITE",
        UserPoolTags={"sim2real": "rename"},
    ))
    assert got == ("InvalidParameterException", _SLASH_MESSAGE.format(value=slashed)), (
        f"a PoolName holding '/' was refused with {got!r}"
    )
    held = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Name"]
    assert held == original, f"after the refused rename the pool is named {held!r}, not {original!r}"

    renamed = f"{original} v2+=,.@_"
    idp.update_user_pool(
        UserPoolId=pool_id, PoolName=renamed, UserPoolTier="LITE",
        UserPoolTags={"sim2real": "rename"},
    )
    now = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Name"]
    assert now == renamed, f"after renaming to {renamed!r} the pool is named {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
