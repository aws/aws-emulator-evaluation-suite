"""new-password-answer-writing-an-attribute-the-client-cannot-write-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-answer-writing-an-attribute-the-client-cannot-write-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

STARTER_SECRET = "Harbor-Thistle-64*glen"
LASTING_SECRET = "Ember-Orchard-37+pass"
ALLOWED_VALUE = "Casey"
BLOCKED_VALUE = "Example"


def _removal(undo, *gone_codes):
    """Run ``undo``; a code in ``gone_codes`` means the resource is already gone, anything else raises."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered with keys {sorted(answer)!r}")


def _snapshot(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user.get("UserAttributes", [])}
    return user["UserStatus"], attrs.get("given_name"), attrs.get("family_name")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer setting an attribute outside the app client's WriteAttributes is
    refused and stores nothing, while the same answer with a writable attribute completes sign-in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-wattr-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_removal(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                            "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"pool id {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-wattr-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        WriteAttributes=["given_name"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), f"app client id {client_id!r}"
    writable = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)[
        "UserPoolClient"].get("WriteAttributes")
    assert writable == ["given_name"], f"the app client's WriteAttributes read back as {writable!r}"

    member = ctx.unique_name("wattr-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, TemporaryPassword=STARTER_SECRET,
                          MessageAction="SUPPRESS")
    ctx.on_cleanup(_removal(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member),
                            "UserNotFoundException", "ResourceNotFoundException"))

    def respond(attribute, value):
        opened = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                   AuthParameters={"USERNAME": member, "PASSWORD": STARTER_SECRET})
        assert opened.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
            f"a temporary-password sign-in opened {opened.get('ChallengeName')!r}"
        )
        return idp.respond_to_auth_challenge(
            ClientId=client_id, ChallengeName="NEW_PASSWORD_REQUIRED", Session=opened["Session"],
            ChallengeResponses={"USERNAME": member, "NEW_PASSWORD": LASTING_SECRET,
                                f"userAttributes.{attribute}": value},
        )

    got = _refused(lambda: respond("family_name", BLOCKED_VALUE))
    assert got == ("InvalidParameterException",
                   f"Input attributes include non-writable attributes for the client {client_id}."), (
        f"setting family_name, which the client cannot write, gave {got!r}"
    )
    after_refusal = _snapshot(idp, pool_id, member)
    assert after_refusal == ("FORCE_CHANGE_PASSWORD", None, None), (
        f"the refused answer left the user as {after_refusal!r}"
    )

    done = respond("given_name", ALLOWED_VALUE)
    assert "ChallengeName" not in done, f"the writable answer led to {done.get('ChallengeName')!r}"
    me = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == member, f"the access token resolves to {me['Username']!r}"
    after_success = _snapshot(idp, pool_id, member)
    assert after_success == ("CONFIRMED", ALLOWED_VALUE, None), (
        f"after the writable answer the user is {after_success!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
