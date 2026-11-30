"""access-token-after-username-reregistered-unconfirmed-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-token-after-username-reregistered-unconfirmed-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]

_PASSWORD = "Tq4-harbor-Lantern-88!"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it returned {answer!r}")


def _guarded(undo, *gone_codes):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _attrs(idp, pool_id, username):
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return user["UserStatus"], {a["Name"]: a["Value"] for a in user["UserAttributes"]}


def _sign_in(idp, client_id, username):
    out = idp.initiate_auth(
        ClientId=client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )
    return out["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access token issued before its username was deleted and signed up again cannot delete the
    new UNCONFIRMED user's attributes: UserNotConfirmedException, attributes untouched, until confirmed.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-reregistered-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "cedar-owner"
    idp.sign_up(
        ClientId=client_id, Username=username, Password=_PASSWORD,
        UserAttributes=[{"Name": "nickname", "Value": "first"}, {"Name": "middle_name", "Value": "Q"}],
    )
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    early_token = _sign_in(idp, client_id, username)

    idp.delete_user_attributes(AccessToken=early_token, UserAttributeNames=["middle_name"])
    status, attrs = _attrs(idp, pool_id, username)
    assert status == "CONFIRMED" and "middle_name" not in attrs and attrs.get("nickname") == "first", (
        f"the confirmed user's own token did not delete middle_name: {status!r} {sorted(attrs)!r}"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    idp.sign_up(
        ClientId=client_id, Username=username, Password=_PASSWORD,
        UserAttributes=[{"Name": "nickname", "Value": "second"}],
    )

    got = _refusal(lambda: idp.delete_user_attributes(
        AccessToken=early_token, UserAttributeNames=["nickname"]
    ))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"DeleteUserAttributes with the pre-delete token answered {got!r}"
    )
    status, attrs = _attrs(idp, pool_id, username)
    assert (status, attrs.get("nickname")) == ("UNCONFIRMED", "second"), (
        f"the refused delete changed the re-registered user: {status!r} nickname={attrs.get('nickname')!r}"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    fresh_token = _sign_in(idp, client_id, username)
    idp.delete_user_attributes(AccessToken=fresh_token, UserAttributeNames=["nickname"])
    status, attrs = _attrs(idp, pool_id, username)
    assert (status, "nickname" in attrs) == ("CONFIRMED", False), (
        f"after confirmation the same delete left status {status!r} and attributes {sorted(attrs)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
