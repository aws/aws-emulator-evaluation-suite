"""delete-user-attributes-while-reset-required-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-attributes-while-reset-required-rejected"
GROUP = "user-self-service"
SERVICES = ["cognito-idp"]

_SECRET = "Quartz-Lantern-42"
_NICK = "Paulo"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _signed_in(idp, pool_id: str, client_id: str, username: str) -> str:
    """Sign ``username`` in with its permanent password and return the access token."""
    answer = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    return answer["AuthenticationResult"]["AccessToken"]


def _attrs(idp, pool_id: str, username: str) -> dict:
    found = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in found["UserAttributes"]}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """DeleteUserAttributes with the token of a user put in RESET_REQUIRED fails with
    PasswordResetRequiredException and keeps the attribute, while a confirmed user's identical call
    removes it, and the same user's call succeeds once its password is set again."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-delattr-reset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-delattr-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    held, steady = "held-member", "steady-member"
    for username in (held, steady):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": "success@simulator.amazonses.com"},
                {"Name": "email_verified", "Value": "true"},
                {"Name": "nickname", "Value": _NICK},
            ],
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
        )
    held_token = _signed_in(idp, pool_id, client_id, held)
    steady_token = _signed_in(idp, pool_id, client_id, steady)

    # Legal neighbour: a confirmed user removes its own optional attribute.
    idp.delete_user_attributes(AccessToken=steady_token, UserAttributeNames=["nickname"])
    steady_left = _attrs(idp, pool_id, steady)
    assert "nickname" not in steady_left, (
        f"a confirmed user's DeleteUserAttributes left nickname in place: {steady_left!r}"
    )

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=held)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=held)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the status was {status!r}"

    refused = _refusal(
        lambda: idp.delete_user_attributes(AccessToken=held_token, UserAttributeNames=["nickname"])
    )
    assert refused == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"DeleteUserAttributes for a RESET_REQUIRED user answered {refused!r}"
    )
    held_after = _attrs(idp, pool_id, held)
    assert held_after.get("nickname") == _NICK, (
        f"the refused DeleteUserAttributes still changed nickname: {held_after.get('nickname')!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=held, Password=_SECRET, Permanent=True)
    restored = idp.admin_get_user(UserPoolId=pool_id, Username=held)["UserStatus"]
    assert restored == "CONFIRMED", f"after AdminSetUserPassword the status was {restored!r}"
    fresh_token = _signed_in(idp, pool_id, client_id, held)
    idp.delete_user_attributes(AccessToken=fresh_token, UserAttributeNames=["nickname"])
    held_final = _attrs(idp, pool_id, held)
    assert "nickname" not in held_final, (
        f"once CONFIRMED again the identical call left nickname in place: {held_final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
