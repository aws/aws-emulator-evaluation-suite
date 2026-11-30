"""admin-add-user-to-group-name-with-space-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-add-user-to-group-name-with-space-rejected"
GROUP = "groups"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _undo(action, *gone: str):
    """A cleanup running ``action()`` that treats only the ``gone`` codes as already deleted."""

    def run_undo() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _member_of(idp, pool_id: str, username: str) -> set[str]:
    names, token = set(), None
    while True:
        kw = {"NextToken": token} if token else {}
        page = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=username, **kw)
        names.update(g["GroupName"] for g in page["Groups"])
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group name made of letters, marks, symbols and punctuation is a valid membership target,
    while one holding a space fails the GroupName pattern and adds no membership.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grpname-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    username = "mary.major"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                         "UserNotFoundException", "ResourceNotFoundException"))

    legal = "ops+on-call.é€"
    idp.create_group(UserPoolId=pool_id, GroupName=legal)
    ctx.on_cleanup(_undo(lambda: idp.delete_group(UserPoolId=pool_id, GroupName=legal),
                         "ResourceNotFoundException"))
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=legal)
    assert _member_of(idp, pool_id, username) == {legal}, (
        f"after the legal add the user belongs to {sorted(_member_of(idp, pool_id, username))!r}"
    )

    spaced = "ops on-call"
    got = _refusal(
        lambda: idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username,
                                            GroupName=spaced)
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{spaced}' at 'groupName' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "[\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}]+",
    ), f"a GroupName holding a space was refused as {got!r}"

    after = _member_of(idp, pool_id, username)
    assert after == {legal}, f"after the refused add the user belongs to {sorted(after)!r}"
    users = idp.list_users_in_group(UserPoolId=pool_id, GroupName=legal)["Users"]
    assert [u["Username"] for u in users] == [username], (
        f"the legal group lists {[u['Username'] for u in users]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
