"""deleted-group-leaves-the-groups-claim-of-later-tokens."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-group-leaves-the-groups-claim-of-later-tokens"
GROUP = "group-claims"
SERVICES = ["cognito-idp"]

_PASSWORD = "Group-Claim-Probe-31"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting a group drops it from cognito:groups in tokens issued afterwards, by sign-in and by
    refresh, and a new group of the same name does not inherit the old membership.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-grpdel-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-grpdel-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    doomed, kept = "editors", "readers"
    idp.create_group(UserPoolId=pool_id, GroupName=doomed, Precedence=1)
    idp.create_group(UserPoolId=pool_id, GroupName=kept, Precedence=2)
    username = ctx.unique_name("sim2real-behav-grpdel-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_PASSWORD, Permanent=True
    )
    for group in (doomed, kept):
        idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)

    def sign_in() -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
        )["AuthenticationResult"]

    def groups_of(tokens: dict) -> tuple[list, list]:
        return (
            sorted(_claims(tokens["AccessToken"]).get("cognito:groups", [])),
            sorted(_claims(tokens["IdToken"]).get("cognito:groups", [])),
        )

    before = sign_in()
    assert groups_of(before) == ([doomed, kept], [doomed, kept]), (
        f"(access, id) cognito:groups before the delete were {groups_of(before)!r}"
    )

    idp.delete_group(UserPoolId=pool_id, GroupName=doomed)
    got = _refusal(lambda: idp.get_group(UserPoolId=pool_id, GroupName=doomed))
    assert got == ("ResourceNotFoundException", "Group not found."), (
        f"GetGroup of the deleted group answered {got!r}"
    )

    # The membership listing may trail the delete; poll it to the converged set.
    deadline = time.monotonic() + 60
    while True:
        listed = sorted(
            g["GroupName"]
            for g in idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=username)["Groups"]
        )
        if listed == [kept] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [kept], f"AdminListGroupsForUser after the delete listed {listed!r}"

    after = sign_in()
    assert groups_of(after) == ([kept], [kept]), (
        f"(access, id) cognito:groups of a sign-in after the delete were {groups_of(after)!r}"
    )
    refreshed = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": before["RefreshToken"]},
    )["AuthenticationResult"]
    assert groups_of(refreshed) == ([kept], [kept]), (
        f"(access, id) cognito:groups of a refresh after the delete were {groups_of(refreshed)!r}"
    )

    idp.create_group(UserPoolId=pool_id, GroupName=doomed, Precedence=1)
    reborn = sign_in()
    assert groups_of(reborn) == ([kept], [kept]), (
        f"a recreated group of the same name restored membership: {groups_of(reborn)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
