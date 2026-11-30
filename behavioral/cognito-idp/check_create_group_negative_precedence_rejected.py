"""create-group-negative-precedence-rejected."""
from __future__ import annotations

import base64
import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-negative-precedence-rejected"
GROUP = "groups"
SERVICES = ["cognito-idp"]

_GONE = ("ResourceNotFoundException",)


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


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a compact JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _group_names(idp, pool_id: str) -> set:
    names = set()
    for page in idp.get_paginator("list_groups").paginate(UserPoolId=pool_id):
        names.update(g["GroupName"] for g in page["Groups"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A group precedence below zero is refused and leaves no group, while precedence zero is
    stored and the group then appears in a member's ID token cognito:groups claim.
    """
    idp = ctx.client("cognito-idp")
    raw = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grp-prec-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), *_GONE))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="precedence-probe",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id), *_GONE))

    refused_name = "below-zero"
    code, message = _refusal(lambda: raw.create_group(
        UserPoolId=pool_id, GroupName=refused_name, Precedence=-1))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value '-1' at 'precedence' failed to satisfy constraint: "
        "Member must have value greater than or equal to 0",
    ), f"precedence -1 was refused with {code!r}: {message!r}"
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_group(UserPoolId=pool_id, GroupName=refused_name), *_GONE))

    code, message = _refusal(lambda: idp.get_group(UserPoolId=pool_id, GroupName=refused_name))
    assert (code, message) == ("ResourceNotFoundException", "Group not found."), (
        f"the refused group read back as {code!r}: {message!r}"
    )

    kept_name = "at-zero"
    idp.create_group(UserPoolId=pool_id, GroupName=kept_name, Precedence=0)
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_group(UserPoolId=pool_id, GroupName=kept_name), *_GONE))
    stored = idp.get_group(UserPoolId=pool_id, GroupName=kept_name)["Group"]
    assert stored.get("Precedence") == 0, f"precedence 0 was stored as {stored.get('Precedence')!r}"

    names = _group_names(idp, pool_id)
    assert names == {kept_name}, f"the pool lists groups {sorted(names)!r}, expected only {kept_name!r}"

    username = "precedence-member"
    password = "Prec-Member-9x!"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", *_GONE))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=kept_name)

    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    groups_claim = _claims(auth["IdToken"]).get("cognito:groups")
    assert groups_claim == [kept_name], (
        f"the ID token carries cognito:groups {groups_claim!r}, expected [{kept_name!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
