"""admin-add-user-to-group-username-with-whitespace-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-add-user-to-group-username-with-whitespace-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

# Letters (one accented), a currency symbol, a digit and punctuation, all admitted by the pattern.
_ADMITTED = "mary.major-é€7_"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _members(idp, pool_id, group):
    names, token = [], None
    while True:
        page = idp.list_users_in_group(
            UserPoolId=pool_id, GroupName=group, **({"NextToken": token} if token else {})
        )
        names += [u["Username"] for u in page["Users"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminAddUserToGroup refuses a Username holding a space, which the name pattern excludes.

    A name drawn from every admitted character class joins the group, and the group lists only it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grpname-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    group = "reviewers"
    idp.create_group(UserPoolId=pool_id, GroupName=group)

    made = idp.admin_create_user(
        UserPoolId=pool_id, Username=_ADMITTED, MessageAction="SUPPRESS"
    )["User"]["Username"]
    assert made == _ADMITTED, f"AdminCreateUser stored the name as {made!r}, expected {_ADMITTED!r}"
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=_ADMITTED, GroupName=group)

    spaced = "mary major"
    got = _refusal(
        lambda: idp.admin_add_user_to_group(UserPoolId=pool_id, Username=spaced, GroupName=group)
    )
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'username' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [\\p{L}\\p{M}\\p{S}\\p{N}\\p{P}]+",
    )
    assert got == want, f"a Username with a space gave {got!r}, expected {want!r}"

    listed = _members(idp, pool_id, group)
    assert listed == [_ADMITTED], f"group {group!r} lists {listed!r}, expected only {[_ADMITTED]!r}"

    groups = [
        g["GroupName"]
        for g in idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=_ADMITTED)["Groups"]
    ]
    assert groups == [group], f"the admitted user belongs to {groups!r}, expected {[group]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
