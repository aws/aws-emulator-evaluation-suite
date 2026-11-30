"""list-users-filter-on-custom-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-users-filter-on-custom-attribute-rejected'
GROUP = 'list-users-filter'
SERVICES = ['cognito-idp']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _selected(idp, pool_id: str, expr: str) -> set[str]:
    """Usernames selected by ``expr`` over all ListUsers pages."""
    users: set[str] = set()
    args = {"UserPoolId": pool_id, "Filter": expr}
    while True:
        page = idp.list_users(**args)
        users.update(u["Username"] for u in page["Users"])
        if "PaginationToken" not in page:
            return users
        args["PaginationToken"] = page["PaginationToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ListUsers filter naming a custom attribute is refused although a user holds that exact
    value, while the same user is found through a searchable standard attribute.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ListUsers.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cuflt-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True,
                 "StringAttributeConstraints": {"MinLength": "1", "MaxLength": "16"}}],
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    member = ctx.unique_name("sim2real-tiered-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Jane"}, {"Name": "custom:tier", "Value": "gold"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    stored = {a["Name"]: a["Value"]
              for a in idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserAttributes"]}
    assert stored.get("custom:tier") == "gold", f"the user's attributes read back as {stored!r}"

    deadline = time.monotonic() + 60
    found = _selected(idp, pool_id, 'given_name = "Jane"')
    while found != {member}:
        if time.monotonic() > deadline:
            raise AssertionError(f"given_name filter selected {sorted(found)!r}, expected the one user")
        time.sleep(2)
        found = _selected(idp, pool_id, 'given_name = "Jane"')

    got = _refusal(lambda: idp.list_users(UserPoolId=pool_id, Filter='custom:tier = "gold"'))
    assert got == ("InvalidParameterException", "Input fails to satisfy the constraints."), (
        f"filtering on custom:tier answered {got!r}"
    )

    prefix = _refusal(lambda: idp.list_users(UserPoolId=pool_id, Filter='custom:tier ^= "go"'))
    assert prefix == got, f"a prefix filter on custom:tier answered {prefix!r}, the exact one {got!r}"

    again = _selected(idp, pool_id, 'given_name = "Jane"')
    assert again == {member}, f"after the refusals the standard filter selected {sorted(again)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
