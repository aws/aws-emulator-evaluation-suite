"""alias-pool-admin-calls-by-sub-rejected-as-unknown-user."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-pool-admin-calls-by-sub-rejected-as-unknown-user"
GROUP = "user-identity"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_NOT_FOUND = ("UserNotFoundException", "User does not exist.", 400)


def _refusal(fn) -> tuple:
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded: keys {sorted(result)!r}")


def _attrs(idp, pool_id: str, username: str) -> tuple:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return user["Username"], {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a case-insensitive pool with an email alias and no UsernameAttributes, a user's sub is
    not a username: AdminGetUser and AdminUpdateUserAttributes by sub fail and write nothing.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-aliassub-"),
        UserPoolTags={"sim2real": CHECK},
        AliasAttributes=["email"],
        AutoVerifiedAttributes=["email"],
        UsernameConfiguration={"CaseSensitive": False},
        Schema=[{"Name": "plan", "AttributeDataType": "String", "Mutable": True}],
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<suffix>"
    )
    assert pool.get("AliasAttributes") == ["email"] and "UsernameAttributes" not in pool, (
        f"pool AliasAttributes {pool.get('AliasAttributes')!r}, "
        f"UsernameAttributes {pool.get('UsernameAttributes')!r}"
    )

    created = idp.admin_create_user(
        UserPoolId=pool_id, Username="alice", MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _MAILBOX},
            {"Name": "email_verified", "Value": "true"},
        ],
    )["User"]
    sub = next(a["Value"] for a in created["Attributes"] if a["Name"] == "sub")
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sub), (
        f"sub {sub!r} is not a lowercase UUID"
    )
    assert sub != "alice", "the sub equals the chosen username"

    by_sub = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=sub))
    assert by_sub == _NOT_FOUND, f"AdminGetUser by sub gave {by_sub!r}, expected {_NOT_FOUND!r}"
    update_by_sub = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=sub,
        UserAttributes=[{"Name": "custom:plan", "Value": "gold"}],
    ))
    assert update_by_sub == _NOT_FOUND, (
        f"AdminUpdateUserAttributes by sub gave {update_by_sub!r}, expected {_NOT_FOUND!r}"
    )

    name, attrs = _attrs(idp, pool_id, "alice")
    assert name == "alice" and attrs.get("sub") == sub, (
        f"AdminGetUser('alice') returned username {name!r} and a sub matching: {attrs.get('sub') == sub}"
    )
    assert "custom:plan" not in attrs, (
        f"custom:plan is {attrs.get('custom:plan')!r} after the refused update by sub"
    )

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username="ALICE",
        UserAttributes=[{"Name": "custom:plan", "Value": "gold"}],
    )
    name, attrs = _attrs(idp, pool_id, "alice")
    assert name == "alice" and attrs.get("custom:plan") == "gold", (
        f"after the update by 'ALICE', user {name!r} has custom:plan {attrs.get('custom:plan')!r}"
    )


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
