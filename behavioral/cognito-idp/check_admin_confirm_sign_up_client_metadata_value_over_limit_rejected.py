"""admin-confirm-sign-up-client-metadata-value-over-limit-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-confirm-sign-up-client-metadata-value-over-limit-rejected"
GROUP = "confirmation"
SERVICES = ["cognito-idp"]

_VALUE_MAX = 131072


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _status(idp, pool_id, username):
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminConfirmSignUp checks a ClientMetadata value's length before the user's state: one
    of 131072 characters reaches the confirmed-user refusal, one of 131073 fails validation."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-confmeta-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))

    username = "richard.roe"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id,
        Username=username,
        Password="Rr" + ctx.unique_name("p-") + "9!",
        Permanent=True,
    )
    assert _status(idp, pool_id, username) == "CONFIRMED", (
        f"a permanent password left the user {_status(idp, pool_id, username)!r}"
    )

    state_refusal = (
        "NotAuthorizedException",
        "User cannot be confirmed. Current status is CONFIRMED",
    )
    empty = _refusal(
        lambda: idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username, ClientMetadata={})
    )
    assert empty == state_refusal, f"empty ClientMetadata got {empty!r}, expected {state_refusal!r}"

    at_limit = _refusal(
        lambda: idp.admin_confirm_sign_up(
            UserPoolId=pool_id, Username=username, ClientMetadata={"origin": "v" * _VALUE_MAX}
        )
    )
    assert at_limit == state_refusal, (
        f"a 131072-character metadata value got {at_limit!r}, expected {state_refusal!r}"
    )

    too_long = "v" * (_VALUE_MAX + 1)
    over = _refusal(
        lambda: idp.admin_confirm_sign_up(
            UserPoolId=pool_id, Username=username, ClientMetadata={"origin": too_long}
        )
    )
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{{origin={too_long}}}' at 'clientMetadata' failed "
        "to satisfy constraint: Map value must satisfy constraint: [Member must have length "
        f"less than or equal to {_VALUE_MAX}, Member must have length greater than or equal to 0]",
    )
    assert over == want, (
        f"a 131073-character metadata value got {over[0]!r} with a {len(over[1])}-character "
        f"message ending {over[1][-300:]!r}, expected the map-value length refusal"
    )

    final = _status(idp, pool_id, username)
    assert final == "CONFIRMED", f"after the refusals the user is {final!r}, expected 'CONFIRMED'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
