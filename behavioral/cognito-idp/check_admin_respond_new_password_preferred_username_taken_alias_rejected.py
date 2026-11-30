"""admin-respond-new-password-preferred-username-taken-alias-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-new-password-preferred-username-taken-alias-rejected"
GROUP = "alias"
SERVICES = ["cognito-idp"]

# The refusal quotes a per-request id from the identity store; it is replaced before comparing.
_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]{36};")
_TAKEN = (
    "AliasExistsException",
    "User account already exists: com.amazonaws.services.identitystoreservice.model.ConflictException: "
    "Duplicate unique attribute value for aws:cognito:system.userAlias (Service: AWSIdentityStoreService; "
    "Status Code: 400; Error Code: ConflictException; Request ID: <request-id>; Proxy: null)",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises, request id masked; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], _REQUEST_ID.sub("Request ID: <request-id>;", err["Message"])
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


def _attrs(idp, pool_id, username) -> tuple[str, dict]:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return user["UserStatus"], {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Answering NEW_PASSWORD_REQUIRED with a preferred_username another user holds as a sign-in alias
    is AliasExistsException and leaves both users as they were; a free handle completes the sign-in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html#user-pool-settings-aliases
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-np-alias-"),
        AliasAttributes=["preferred_username"],
        UserPoolTags={"sim2real": "new-password-alias-collision"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="alias-app", ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH"]
    )["UserPoolClient"]["ClientId"]

    holder = ctx.unique_name("sim2real-np-holder-")
    holder_password = "Holder-Alias-7w!"
    taken = ctx.unique_name("handle-taken-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=holder,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "preferred_username", "Value": taken}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=holder, Password=holder_password, Permanent=True)

    newcomer = ctx.unique_name("sim2real-np-new-")
    temporary = "Temporary-Pass-3k!"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=newcomer, MessageAction="SUPPRESS", TemporaryPassword=temporary
    )

    def challenge() -> str:
        answer = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": newcomer, "PASSWORD": temporary},
        )
        assert answer.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
            f"a user with a temporary password was challenged with {answer.get('ChallengeName')!r}"
        )
        return answer["Session"]

    def respond(session: str, handle: str):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={
                "USERNAME": newcomer,
                "NEW_PASSWORD": "Newcomer-Final-5m!",
                "userAttributes.preferred_username": handle,
            },
        )

    got = _refusal(lambda s=challenge(): respond(s, taken))
    assert got == _TAKEN, f"claiming a held preferred_username in the challenge answered {got!r}"

    status, attrs = _attrs(idp, pool_id, newcomer)
    assert status == "FORCE_CHANGE_PASSWORD", f"the refused challenge moved the newcomer to {status!r}"
    assert "preferred_username" not in attrs, f"the refused handle was stored: {attrs.get('preferred_username')!r}"
    _, holder_attrs = _attrs(idp, pool_id, holder)
    assert holder_attrs.get("preferred_username") == taken, (
        f"the holder's alias changed to {holder_attrs.get('preferred_username')!r}"
    )
    by_alias = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": taken, "PASSWORD": holder_password},
    )["AuthenticationResult"]
    assert by_alias.get("AccessToken"), "the holder could no longer sign in with its alias"

    free = ctx.unique_name("handle-free-")
    done = respond(challenge(), free)
    assert done.get("AuthenticationResult", {}).get("AccessToken"), (
        f"a free preferred_username did not complete the challenge: {sorted(done)!r}"
    )
    status, attrs = _attrs(idp, pool_id, newcomer)
    assert (status, attrs.get("preferred_username")) == ("CONFIRMED", free), (
        f"after the accepted answer the newcomer is {status!r} with handle {attrs.get('preferred_username')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
