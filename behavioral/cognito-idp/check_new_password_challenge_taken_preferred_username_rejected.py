"""new-password-challenge-taken-preferred-username-rejected."""
from __future__ import annotations

import base64
import os
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-challenge-taken-preferred-username-rejected"
GROUP = "aliases"
SERVICES = ["cognito-idp"]

# The refusal names the identity store request it failed in; that id is masked before comparing.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ALIAS_TAKEN = (
    "AliasExistsException",
    "User account already exists: "
    "com.amazonaws.services.identitystoreservice.model.ConflictException: "
    "Duplicate unique attribute value for aws:cognito:system.userAlias "
    "(Service: AWSIdentityStoreService; Status Code: 400; Error Code: ConflictException; "
    "Request ID: <id>; Proxy: null)",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """(code, message with request ids masked) of the ClientError ``fn`` raises; success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _UUID.sub("<id>", err["Message"])
    raise AssertionError(f"the challenge response was expected to be refused but returned {result!r}")


def _password(tag: str) -> str:
    return tag + "-" + base64.b32encode(os.urandom(10)).decode().lower() + "7%"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Answering NEW_PASSWORD_REQUIRED with a preferred_username another user holds as alias or
    username is refused with AliasExistsException, the user stays unconfirmed, and a free one signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-npalias-pool-"),
        AliasAttributes=["preferred_username"],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-npalias-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    holder = ctx.unique_name("sim2real-npalias-holder-")
    held_alias = ctx.unique_name("npalias-held-")
    idp.admin_create_user(UserPoolId=pool_id, Username=holder, MessageAction="SUPPRESS")
    idp.admin_update_user_attributes(
        UserPoolId=pool_id,
        Username=holder,
        UserAttributes=[{"Name": "preferred_username", "Value": held_alias}],
    )

    newcomer = ctx.unique_name("sim2real-npalias-new-")
    temporary = _password("Tmp")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=newcomer, TemporaryPassword=temporary, MessageAction="SUPPRESS"
    )
    challenge = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": newcomer, "PASSWORD": temporary},
    )
    assert challenge.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a user with a temporary password got challenge {challenge.get('ChallengeName')!r}"
    )
    session = challenge["Session"]
    chosen = _password("New")

    def answer(alias: str):
        return idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={
                "USERNAME": newcomer,
                "NEW_PASSWORD": chosen,
                "userAttributes.preferred_username": alias,
            },
        )

    for taken, what in ((held_alias, "alias"), (holder, "username")):
        got = _refused(lambda taken=taken: answer(taken))
        assert got == _ALIAS_TAKEN, (
            f"a preferred_username equal to another user's {what} answered {got!r}, "
            f"expected {_ALIAS_TAKEN!r}"
        )

    state = idp.admin_get_user(UserPoolId=pool_id, Username=newcomer)
    attrs = {a["Name"]: a["Value"] for a in state["UserAttributes"]}
    assert state["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
        f"after refused answers the user's status is {state['UserStatus']!r}"
    )
    assert "preferred_username" not in attrs, f"a refused answer stored an alias: {attrs!r}"
    owner = idp.admin_get_user(UserPoolId=pool_id, Username=held_alias)["Username"]
    assert owner == holder, "the held alias no longer resolves to the user holding it"

    free_alias = ctx.unique_name("npalias-free-")
    done = answer(free_alias)
    tokens = done.get("AuthenticationResult")
    assert tokens and tokens.get("AccessToken"), (
        f"a free preferred_username did not complete sign-in: {sorted(done)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    mine = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert me["Username"] == newcomer and mine.get("preferred_username") == free_alias, (
        f"the signed-in user reads preferred_username {mine.get('preferred_username')!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=free_alias)["UserStatus"]
    assert status == "CONFIRMED", f"after the new password the user's status is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
