"""update-user-pool-minimum-length-below-floor-rejected-keeps-sign-up-at-six."""
from __future__ import annotations

import re

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-minimum-length-below-floor-rejected-keeps-sign-up-at-six"
GROUP = "password-policy"
SERVICES = ["cognito-idp"]

_FLOOR = 6
_AT_FLOOR = "q7#Lm2"
_BELOW_FLOOR = _AT_FLOOR[:-1]
_RELAXED_POLICY = {
    "RequireUppercase": False,
    "RequireLowercase": False,
    "RequireNumbers": False,
    "RequireSymbols": False,
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that tolerates only the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A MinimumLength of 5 is refused on UpdateUserPool, the stored floor stays 6, and SignUp
    keeps refusing a 5-character password while a 6-character one signs up and signs in.
    """
    idp = ctx.client("cognito-idp")
    unvalidated = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-minlen-"),
        Policies={"PasswordPolicy": {"MinimumLength": _FLOOR, **_RELAXED_POLICY}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned Id {pool_id!r}, expected <region>_<alphanumerics> of at most 55 "
        f"characters in {ctx.region}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="floor-signup",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned ClientId {client_id!r}, expected 1-128 word characters or +"
    )

    # Positive control: a password exactly at the floor signs up and signs in.
    first = ctx.unique_name("floor-a-").lower()
    idp.sign_up(ClientId=client_id, Username=first, Password=_AT_FLOOR)
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=first)
    auth = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": first, "PASSWORD": _AT_FLOOR},
    )
    me = idp.get_user(AccessToken=auth["AuthenticationResult"]["AccessToken"])
    assert me["Username"] == first, (
        f"GetUser with the access token of a {_FLOOR}-character sign-in named {me['Username']!r}, "
        f"expected {first!r}"
    )

    # The one break: an update that lowers the floor below 6.
    refused = _refusal(lambda: unvalidated.update_user_pool(
        UserPoolId=pool_id,
        Policies={"PasswordPolicy": {"MinimumLength": _FLOOR - 1, **_RELAXED_POLICY}},
    ))
    assert refused == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{_FLOOR - 1}' at "
        "'policies.passwordPolicy.minimumLength' failed to satisfy constraint: "
        f"Member must have value greater than or equal to {_FLOOR}",
    ), f"UpdateUserPool with MinimumLength {_FLOOR - 1} gave {refused!r}"

    stored = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
    assert stored["MinimumLength"] == _FLOOR, (
        f"after the refused update DescribeUserPool reads MinimumLength "
        f"{stored['MinimumLength']!r}, expected {_FLOOR}"
    )

    # The data plane still enforces the floor: a 5-character password is refused at sign-up.
    second = ctx.unique_name("floor-b-").lower()
    short = _refusal(lambda: idp.sign_up(ClientId=client_id, Username=second,
                                         Password=_BELOW_FLOOR))
    assert short == (
        "InvalidPasswordException",
        "Password did not conform with policy: Password not long enough",
    ), f"SignUp with a {len(_BELOW_FLOOR)}-character password gave {short!r}"

    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=second))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser for the refused sign-up gave {absent!r}, expected the user to be absent"
    )

    # Legal neighbour: the same username with a password at the floor is accepted.
    created = idp.sign_up(ClientId=client_id, Username=second, Password=_AT_FLOOR)
    assert created["UserConfirmed"] is False, (
        f"SignUp at the floor returned UserConfirmed {created['UserConfirmed']!r}, expected False"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=second)["UserStatus"]
    assert status == "UNCONFIRMED", (
        f"AdminGetUser after the accepted sign-up read UserStatus {status!r}, expected UNCONFIRMED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
