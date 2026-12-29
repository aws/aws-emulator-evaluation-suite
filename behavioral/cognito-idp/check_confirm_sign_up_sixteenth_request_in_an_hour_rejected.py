"""confirm-sign-up-sixteenth-request-in-an-hour-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-sign-up-sixteenth-request-in-an-hour-rejected"
GROUP = "sign-up-confirmation"
SERVICES = ["cognito-idp"]

_HOURLY = 15
_CODE = "424242"
_PASSPHRASE = "Tq9#sixteen-Requests-Cap"
_ALREADY = ("NotAuthorizedException", "User cannot be confirmed. Current status is CONFIRMED")
_CAPPED = ("LimitExceededException", "Attempt limit exceeded, please try after some time.")


def _answer(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a refusal was expected, the call was accepted: {sorted(out)!r}")


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ConfirmSignUp answers 15 requests for one user within an hour and refuses the 16th with the
    attempt limit; another user is still answered, and the limited user stays confirmed and signs in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cfhour-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-cfhour-app-"),
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    limited = ctx.unique_name("sim2real-behav-cfhour-a-")
    other = ctx.unique_name("sim2real-behav-cfhour-b-")
    for who in (limited, other):
        idp.sign_up(ClientId=app, Username=who, Password=_PASSPHRASE)
        idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=who)

    # The SDK retries a limit answer as a throttle; one attempt keeps each request a single call.
    single = ctx.client("cognito-idp", config=Config(retries={"mode": "standard", "total_max_attempts": 1}))

    def confirm(who):
        return _answer(lambda: single.confirm_sign_up(ClientId=app, Username=who, ConfirmationCode=_CODE))

    answers = []
    # Stop at the first limit answer, so no request is sent past it.
    for _ in range(_HOURLY + 1):
        answers.append(confirm(limited))
        if answers[-1] == _CAPPED:
            break
    assert answers[:_HOURLY] == [_ALREADY] * _HOURLY, (
        f"the first {_HOURLY} requests answered {answers[:_HOURLY]!r}"
    )
    assert answers[_HOURLY:] == [_CAPPED], f"request {_HOURLY + 1} answered {answers[_HOURLY:]!r}"

    first_other = confirm(other)
    assert first_other == _ALREADY, f"another user's first request answered {first_other!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=limited)["UserStatus"]
    assert status == "CONFIRMED", f"the limited user is {status!r}, expected CONFIRMED"
    tokens = idp.initiate_auth(
        ClientId=app,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": limited, "PASSWORD": _PASSPHRASE},
    )["AuthenticationResult"]
    assert tokens.get("TokenType") == "Bearer", f"the limited user's sign-in gave {sorted(tokens)!r}"
    assert len(tokens["IdToken"].split(".")) == 3, "the limited user's id token is not a JWS"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
