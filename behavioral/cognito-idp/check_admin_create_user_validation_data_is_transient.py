"""admin-create-user-validation-data-is-transient."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-create-user-validation-data-is-transient"
GROUP = "users"
SERVICES = ["cognito-idp"]


def _undo(action, *gone: str):
    """A cleanup running ``action()`` that treats only the ``gone`` codes as already deleted."""

    def run_undo() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ValidationData sent to AdminCreateUser in a pool with no pre sign-up trigger is not stored:
    users created with a 2048- and a 2049-character value both read back holding only their sub.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-valdata-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))

    sizes = {"richard.roe": 2048, "martha.rivera": 2049}
    for username, size in sizes.items():
        made = idp.admin_create_user(
            UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
            ValidationData=[{"Name": "invite", "Value": "v" * size}],
        )["User"]
        ctx.on_cleanup(_undo(
            lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
            "UserNotFoundException", "ResourceNotFoundException",
        ))
        assert made["Username"] == username, f"the created user is named {made['Username']!r}"

    for username, size in sizes.items():
        user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
        assert user["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
            f"the user given {size} characters of ValidationData reads back as "
            f"{user['UserStatus']!r}"
        )
        names = sorted(a["Name"] for a in user["UserAttributes"])
        assert names == ["sub"], (
            f"the user given {size} characters of ValidationData holds attributes {names!r}"
        )

    listed = set()
    for page in idp.get_paginator("list_users").paginate(UserPoolId=pool_id):
        listed.update(u["Username"] for u in page["Users"])
    assert listed == set(sizes), f"ListUsers returned {sorted(listed)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
